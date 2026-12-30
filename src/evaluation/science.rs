use super::{
    Assessment, Method, OpenTaskKey, ReceiptBranch, Trace, WarrantBasis,
    argument_evidence::CaseWarrant,
    usage::{OUTCOME, RECEIPT},
};
use crate::prelude::*;
use crate::{
    evaluation::{ArgumentEvidence, Receipt, Status},
    profile::{CALIBRATION_EVENT_IDENTITY, MEASUREMENT_PROFILE},
    science::{
        self, BoundRule, Calculation, Engine, Interpretation, Judgment, MAX_ITEMS,
        Problem::{self, *},
        Synthesis,
    },
    store::{EVIDENCE_DEPTH, ReadBudget},
};

impl Document {
    pub(crate) fn score_only(&self) -> bool {
        self.fields.get("score_only").is_some_and(|v| v == true)
    }

    /// Predicate names only select a built-in interpretation without an explicit method.
    pub(crate) fn builtin_predicate(&self) -> Option<&str> {
        if self.has_science_rule() || self.has_role(science::CHECKER_ROLE) {
            return None;
        }
        self.text_field("predicate")
    }
}

impl super::EvaluationContext<'_, '_> {
    pub(super) fn imported_roots(&self, premises: &IdSet) -> BTreeMap<&str, Vec<Id>> {
        let docs = self.documents();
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

    fn check_calculation(&self, calculation: &Calculation, enclosing: usize) -> Result<()> {
        calculation.value.check_json_depth(enclosing)?;
        for value in calculation.derivations.values() {
            value.check_json_depth(enclosing + 1)?;
        }
        ensure!(
            calculation
                .sources
                .iter()
                .all(|&(_, source)| source != self.query.target && source != self.query.policy),
            Invalid
        );
        Ok(())
    }

    fn engine(&self, budget: usize) -> Result<Engine<'_>> {
        Ok(Engine::new(
            self.documents(),
            self.science_grants()?,
            &self.claim,
            budget,
        ))
    }

    pub(super) fn bind_rule<'a>(
        &'a self,
        argument: &'a Document,
        id: Id,
        budget: usize,
    ) -> Result<BoundRule<'a>> {
        science::bind_rule(self.engine(budget)?, argument, id)
    }

    pub(super) fn defined_rule(
        &self,
        argument: &Document,
        binding: Result<BoundRule<'_>>,
        proof: &mut ArgumentEvidence,
        trace: &mut Trace,
        bytes: &mut ReadBudget,
        forwarded: Option<&mut usize>,
    ) -> Result<(CaseWarrant, science::Requirements)> {
        let claim = &self.claim;
        // Equating two calibration events requires its own authority.
        ensure!(
            claim.builtin_predicate() != Some(CALIBRATION_EVENT_IDENTITY),
            Incompatible
        );
        if claim.report_rule() {
            ensure!(
                !claim.has_role(MEASUREMENT_PROFILE) || claim.measures(),
                Invalid
            );
            ensure!(argument.roles(OUTCOME).count() <= MAX_ITEMS, Limit);
            for id in argument.roles(OUTCOME) {
                let report = self.doc(id, Kind::Occurrence)?;
                let coordinates = super::MeasurementUse::from_reading(report);
                ensure!(
                    !claim.measures() || coordinates.matches_declared_coordinates(claim),
                    OutsideScope
                );
                let signature =
                    self.warrant_signature(id, &claim.scope, OUTCOME, coordinates, trace)?;
                trace.receipt.pass(
                    "report authority",
                    "verified the signed observation",
                    &[proof.argument, id, signature],
                );
            }
        }
        let observations = binding.as_ref().ok().and_then(BoundRule::observations);
        let corrections = self.calibration_cases(argument, observations, trace)?;
        let (calculation, verdict, requirements) = science::evaluate(
            binding?,
            &mut (self.evidence.horizon, bytes),
            &corrections,
            trace,
            |trace, profile, name, witness, role| {
                let review = self.doc(witness, Kind::Assessment)?;
                ensure!(
                    self.targets_claim(review)?
                        && review.unqualified(science::CHECKER_ROLE)? == Some(profile)
                        && review.text_field("criterion") == Some(name),
                    OutsideScope
                );
                let signature = self.signed_review(witness, review, role, trace)?;
                let source = review.one("source-input")?;
                self.doc(source, Kind::Occurrence)?;
                trace.receipt.pass(
                    "criterion witness",
                    "verified the signed criterion and its typed input",
                    &[proof.argument, profile, witness, signature, source],
                );
                Ok(source)
            },
        )?;
        let out = &mut trace.receipt;
        // Body, fields, transcript, branches, branch, calculation.
        self.check_calculation(&calculation, 6)?;
        for &(record, source) in &calculation.sources {
            proof.cite(record, source);
        }
        if let Some(remaining) = forwarded {
            *remaining -= calculation.operations;
            ensure!(
                !verdict.is_empty(),
                "typed judgments require their own evaluation"
            );
        } else if argument.argument_method() == Some(Method::Custom) {
            proof.result = None;
            proof.basis = Some(WarrantBasis::Computed);
            out.pass(
                science::CHECKER_ROLE,
                "reproduced the registered contribution",
                &[proof.argument, argument.one(science::CHECKER_ROLE)?],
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
        out.branches.push(ReceiptBranch::Calculation {
            calculation: Box::new(calculation),
        });
        Ok((verdict.alternatives(), requirements))
    }

    /// Interpretations can introduce their own premises. Resolve their notices
    /// before deciding whether the query covers every required correction.
    pub(super) fn check_interpretation(
        &self,
        slot: &Interpretation,
        id: Id,
        assessment: &mut Assessment,
    ) -> Result<Vec<(Id, Id)>> {
        let trace = &mut assessment.trace;
        let out = &mut trace.receipt;
        let primary = *slot == Interpretation::Judgment;
        if primary {
            ensure!(
                out.notice_scan_complete()
                    && out.frontier.is_empty()
                    && assessment.checked_arguments.len() == out.argument_evidence.len(),
                JudgmentIncomplete
            );
        }
        let docs = self.documents();
        let (full, independent) =
            self.premise_walk(id, docs.get(&id), None, Some(&assessment.checked_arguments))?;
        out.dependencies.extend(&full.visited);
        let walk = independent.as_ref().unwrap_or(&full);
        if let Some(missing) = trace.record_gaps(walk) {
            if trace.receipt.judgment.is_some() && !primary {
                trace
                    .receipt
                    .synthesis_frontier
                    .insert(id, walk.frontier.keys().copied().collect());
            }
            bail!(Unavailable(missing));
        }
        let scope = &self.claim.scope;
        let usage = Default::default();
        ensure!(
            !self.blocked(id, walk, scope, usage, &mut Vec::new(), trace)?,
            Challenged
        );
        // A signed interpretation is an instruction to reproduce a result
        // on the selected arguments. It cannot supply an argument or a vote.
        let mut chain = Vec::new();
        let mut current = id;
        while let Some(d) = docs.get(&current)
            && d.has_role(RECEIPT)
        {
            ensure!(
                d.kind == Kind::Derivation
                    && d.same_context(&self.claim)
                    && d.inputs.len() == 2
                    && d.fields.is_empty()
                    && d.unqualified(RECEIPT)?.is_some(),
                Invalid
            );
            let selected = d.unqualified("interpretation")?.context(Invalid)?;
            let (signed, _, sig) = self.signed_assessment(d, usage, trace)?;
            trace.receipt.pass(
                "delegated interpretation",
                "verified the assessor signature on the selected receipt",
                &[current, signed, sig, selected],
            );
            chain.push((signed, selected));
            current = selected;
            ensure!(chain.len() <= EVIDENCE_DEPTH, Depth);
        }
        Ok(chain)
    }

    pub(super) fn interpret_arguments(
        &self,
        slot: Interpretation,
        id: Id,
        chain: Vec<(Id, Id)>,
        assessment: &mut Assessment,
        remaining: &mut usize,
    ) -> Result<()> {
        // Only a successful interpretation consumes shared result capacity.
        let mut available = *remaining;
        let out = &assessment.trace.receipt;
        let mut reader = (self.evidence.horizon, &mut assessment.read_budget);
        let engine = self.engine(self.query.budget)?;
        let (mut interpretation, required) = science::synthesize(
            engine.reading(&mut reader),
            chain.last().map_or(id, |&(_, selected)| selected),
            out,
            &assessment.checked_arguments,
            &mut available,
            chain.is_empty() && matches!(slot, Interpretation::Named(_)),
        )?;
        for (signed, selected) in chain {
            ensure!(
                out.frontier.is_empty()
                    && assessment.checked_arguments.len() == out.argument_evidence.len()
                    && interpretation.calculation.value.closed(),
                JudgmentIncomplete
            );
            interpretation.derivation = selected;
            self.verify_interpretation(signed, &interpretation, assessment, &required)?;
        }
        interpretation.derivation = id;
        // Named judgments are nested one level deeper in the interpretations map.
        let enclosing = 5 + usize::from(matches!(slot, Interpretation::Named(_)));
        self.check_calculation(&interpretation.calculation, enclosing)?;
        ensure!(
            slot == Interpretation::Synthesis || interpretation.calculation.value.closed(),
            JudgmentIncomplete
        );
        *remaining = available;
        let out = &mut assessment.trace.receipt;
        out.pass(slot.role(), "interpreted the selected arguments", &[id]);
        match slot {
            Interpretation::Judgment => {
                out.judgment = Some(Judgment::Issued(Box::new(interpretation)))
            }
            Interpretation::Synthesis => out.synthesis = Some(interpretation),
            Interpretation::Named(name) => {
                out.interpretations
                    .insert(name, Judgment::Issued(Box::new(interpretation)));
            }
        }
        Ok(())
    }
}

impl Trace {
    /// Unknown arguments retain the original diagnostic. Interpretations
    /// expose only a typed reason and bind it to the selected derivation.
    pub(super) fn scientific_error(
        &mut self,
        id: Id,
        interpretation: Option<&str>,
        error: anyhow::Error,
    ) {
        let out = &mut self.receipt;
        let reason = match (error.downcast_ref::<Problem>(), interpretation) {
            (Some(reason), _) => *reason,
            (None, Some(_)) => Invalid,
            (None, None) => return out.unknown("argument warrant", &error.to_string(), &[id]),
        };
        let code = reason.code();
        if let Some(role) = interpretation {
            let inputs: &[_] = match reason.input() {
                Some(extra) if extra != id => &[id, extra],
                _ => &[id],
            };
            out.open(
                OpenTaskKey::new(role, None, inputs).criterion(None, code),
                code,
            );
            out.check(role, Status::Unknown, code, inputs);
        } else {
            out.open_named(code, reason.input().as_slice(), code);
            out.check("argument warrant", Status::Unknown, code, &[id]);
        }
        match reason {
            Budget => self.coverage.step_budget.insert(id),
            Depth => self.coverage.depth_limit.insert(id),
            ByteBudget(source) => self.coverage.byte_budget.insert(source),
            _ => return,
        };
    }
}

impl Receipt {
    /// Judgment slots can be open. The supplementary synthesis is optional.
    pub(crate) fn judgments(&self) -> impl Iterator<Item = &Judgment> {
        self.judgment.iter().chain(self.interpretations.values())
    }

    /// Issued primary, named and supplementary results in deterministic order.
    /// A caller can retain every reading for one condition without inferring a vote.
    pub fn typed_results(&self) -> impl Iterator<Item = &Synthesis> {
        self.judgments()
            .filter_map(Judgment::issued)
            .chain(&self.synthesis)
    }

    /// A comparison reads two conclusions without voting on the underlying claim.
    pub fn comparisons(&self) -> impl Iterator<Item = &Synthesis> {
        self.typed_results().filter(|v| !v.readings.is_empty())
    }

    pub(crate) fn calculations(&self) -> impl Iterator<Item = &Calculation> {
        self.typed_results()
            .map(|r| &r.calculation)
            .chain(self.branches.iter().filter_map(ReceiptBranch::calculation))
    }

    /// Validate the shape of an issuer's report. Only historical replay verifies
    /// the selections, the actual frontier and every calculation against the archive.
    pub(crate) fn validate_interpretations(&self) -> Result<()> {
        let count = self.judgments().count() + usize::from(self.synthesis.is_some());
        let included = |value: &Synthesis| {
            self.horizon_complete
                && self.dependencies.contains(&value.derivation)
                && value
                    .condition
                    .is_none_or(|id| self.dependencies.contains(&id))
        };
        ensure!(
            count <= MAX_ITEMS
                && self.interpretations.keys().all(|name| science::label(name))
                && self.typed_results().all(included)
                && self
                    .judgments()
                    .filter_map(Judgment::issued)
                    .all(|r| r.calculation.value.closed()),
            "inconsistent scientific interpretation"
        );
        let ordinary = |s: &Synthesis| s.readings.is_empty();
        ensure!(
            self.judgment
                .as_ref()
                .and_then(Judgment::issued)
                .is_none_or(ordinary)
                && self.synthesis.as_ref().is_none_or(ordinary),
            "comparison cannot be primary"
        );
        let originals: BTreeSet<_> = self
            .typed_results()
            .filter(|s| ordinary(s) && s.calculation.value.closed())
            .map(|s| (s.derivation, s.condition))
            .collect();
        for v in self.comparisons() {
            ensure!(
                v.facts.is_empty()
                    && v.series.is_empty()
                    && v.readings.len() == 2
                    && v.readings.values().collect::<BTreeSet<_>>().len() == 2
                    && v.readings.iter().all(|(name, id)| science::label(name)
                        && *id != v.derivation
                        && originals.contains(&(*id, v.condition))),
                "inconsistent reading comparison"
            );
        }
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
        for result in self.typed_results() {
            let value = &result.calculation.value;
            if result.readings.is_empty() && value.closed() {
                let (first, ids, different) = groups
                    .entry((result.condition, value.kind()))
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
}
