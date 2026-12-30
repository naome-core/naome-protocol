use super::{
    Assessment, AssessmentCoverage, Method, OpenTaskKey, ReceiptBranch, Trace, WarrantBasis,
    argument_evidence::CaseWarrant,
    replay::ReportedAssessment,
    usage::{ASSESSOR, OUTCOME, active_inputs},
};
use crate::prelude::*;
use crate::{
    evaluation::{ArgumentEvidence, Receipt, Status},
    profile::{CALIBRATION_EVENT_IDENTITY, MEASUREMENT_PROFILE, PROFILE_ID},
    science::{
        self, BoundRule, Calculation, Engine, Interpretation, Judgment, MAX_ITEMS,
        Problem::{self, *},
        Synthesis,
    },
    store::{Archive, EVIDENCE_DEPTH, InventoryReader, ReadBudget},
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
    /// Reuse a local result only after checking the issuer's application and
    /// resource grants. The preceding diagnostic branches are evidence too.
    pub(super) fn same_computation(
        &self,
        id: Id,
        issuer: &science::Grants,
        required: &science::Requirements,
        limit: usize,
        recorded: &[ReceiptBranch],
        local: &[ReceiptBranch],
    ) -> Result<bool> {
        use ReceiptBranch::Calculation;
        issuer.application(&self.claim, self.doc(id, Kind::Argument)?, id)?;
        Ok(matches!((recorded, local),
            ([prior @ .., Calculation { calculation: a }], [checked @ .., Calculation { calculation: b }])
            if prior == checked && b.operations <= limit && a.same_evidence(b, issuer, self.documents(), required)))
    }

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

    pub(super) fn imported_premises(
        &self,
        premises: &IdSet,
        roots: &[Id],
        remaining: &mut usize,
    ) -> Result<IdSet> {
        let docs = self.documents();
        let walk = Archive::walk_inputs(roots, *remaining, self.query.budget, |id| {
            Ok(docs
                .get(&id)
                .into_iter()
                .flat_map(Document::active_links)
                .map(|edge| edge.target)
                .filter(|id| premises.contains(id))
                .collect())
        })?;
        ensure!(walk.frontier.is_empty(), Budget);
        *remaining -= walk.visited.len();
        Ok(walk.visited)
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
            ensure!(argument.roles(OUTCOME.input).count() <= MAX_ITEMS, Limit);
            for id in argument.roles(OUTCOME.input) {
                let report = self.doc(id, Kind::Occurrence)?;
                let coordinates = super::MeasurementUse::from_reading(report);
                ensure!(
                    !claim.measures() || coordinates.matches_declared_coordinates(claim),
                    OutsideScope
                );
                let signature =
                    self.warrant_signature(id, &claim.scope, OUTCOME.signer, coordinates, trace)?;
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
    ) -> Option<Vec<(Id, Id)>> {
        let run = (|| -> Result<_> {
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
                && d.has_role("receipt")
            {
                ensure!(
                    d.kind == Kind::Derivation
                        && d.same_context(&self.claim)
                        && d.inputs.len() == 2
                        && d.fields.is_empty()
                        && d.unqualified("receipt")?.is_some(),
                    Invalid
                );
                let selected = d.unqualified("interpretation")?.context(Invalid)?;
                let (signed, _) = self.delegated_assessment(d)?;
                let sig = self.warrant_signature(signed, scope, ASSESSOR.signer, usage, trace)?;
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
        })();
        run.map_err(|error| {
            assessment
                .trace
                .interpretation_error(slot.role(), id, error)
        })
        .ok()
    }

    fn verify_interpretation(
        &self,
        signed: Id,
        expected: &Synthesis,
        assessment: &Assessment,
        required: &science::Requirements,
    ) -> Result<()> {
        let checked = &assessment.trace.receipt;
        let arguments = assessment
            .requirements
            .as_ref()
            .context(ConclusionMismatch)?;
        let document = self.doc(signed, Kind::Assessment)?;
        let report = ReportedAssessment::read(document)?.context(Invalid)?;
        let mut r = report.receipt;
        let scope = report.scope;
        let view = self.evidence.horizon;
        let head = view.linked_snapshot(scope.evidence_head)?;
        ensure!(view.covers(&head)?, Unavailable(scope.evidence_head));
        let original = InventoryReader::materialized(view.archive, &head);
        let mut budget = assessment.read_budget.shared_allowance();
        let limit = scope.budget.min(self.query.budget);
        ensure!(expected.calculation.operations <= limit, Budget);
        // Any completed assessment had to inspect the whole original record set.
        let scan = ReadBudget::new(scope.byte_limit);
        for (i, id) in head.records().enumerate() {
            ensure!(i < limit, Budget);
            let size = self
                .evidence
                .inventory
                .inspected_size(id)
                .context(Unavailable(id))?;
            scan.charge(size).context(ByteBudget(id))?;
        }
        // The signed dependency list alone cannot establish that its inputs
        // were readable at issuance. Rebuild the closure from the actual roots.
        let mut roots = self.query.arguments.to_vec();
        roots.push(expected.derivation);
        let historical = science::load_inputs(&original, &roots, limit, &mut budget)?;
        // The historical walk verifies access through previous versions.
        // Active links include blobs. Record profiles and grants are
        // implicit inputs in the archive and must be present in the proof.
        let mut active = active_inputs(roots, |id| historical.get(&id));
        let deps = &r.dependencies;
        active.insert(*PROFILE_ID);
        ensure!(active.is_subset(deps), ConclusionMismatch);
        for &id in deps {
            let grant = original
                .readable_bounded(id, &mut budget)
                .map_err(|e| science::read_error(id, e))?;
            if id.is_record() && active.contains(&id) {
                ensure!(deps.contains(&grant), ConclusionMismatch);
            }
        }
        let issuer = self.doc(scope.policy, Kind::Policy)?;
        let grants = science::Grants::read(issuer)?;
        let selected = issuer
            .interpretations()?
            .into_iter()
            .filter(|&(_, id)| id == expected.derivation)
            .find_map(|(slot, id)| {
                match slot {
                    Interpretation::Judgment => r.judgment.as_ref()?.issued(),
                    Interpretation::Synthesis => r.synthesis.as_ref(),
                    Interpretation::Named(name) => r.interpretations.get(&name)?.issued(),
                }
                .filter(|v| v.derivation == id)
            })
            .context(ConclusionMismatch)?;
        let Synthesis {
            derivation,
            condition,
            facts,
            series,
            calculation,
        } = selected;
        ensure!(
            r.frontier.is_empty()
                && deps.contains(&scope.policy)
                && condition == &expected.condition
                && facts == &expected.facts
                && series == &expected.series
                && calculation.same_evidence(
                    &expected.calculation,
                    &grants,
                    self.documents(),
                    required
                )
                && r.typed_results()
                    .all(|value| &value.derivation != derivation || value == selected)
                && r.argument_evidence.len() == checked.argument_evidence.len()
                && r.branches.len() == checked.branches.len(),
            ConclusionMismatch
        );
        for (prior, local) in r.arguments().zip(checked.arguments()) {
            let prior = prior?;
            let super::ArgumentView {
                proof: local,
                checks,
                branches: verified,
            } = local?;
            let recorded = prior.branches;
            if local.basis == Some(WarrantBasis::Computed) {
                let id = local.argument;
                let required = arguments.get(&id).context(ConclusionMismatch)?;
                ensure!(
                    self.same_computation(id, &grants, required, limit, recorded, verified)?,
                    ConclusionMismatch
                );
            } else {
                ensure!(recorded == verified, ConclusionMismatch);
            }
            // Whole-query checks before the arguments can have different offsets.
            ensure!(
                prior.checks == checks
                    && checks
                        .iter()
                        .flat_map(|c| &c.inputs)
                        .all(|id| deps.contains(id)),
                ConclusionMismatch
            );
        }
        for (prior, local) in r
            .argument_evidence
            .iter_mut()
            .zip(&checked.argument_evidence)
        {
            prior.checks = local.checks.clone();
        }
        ensure!(
            r.argument_evidence == checked.argument_evidence,
            ConclusionMismatch
        );
        Ok(())
    }

    pub(super) fn interpret_arguments(
        &self,
        (slot, id, chain): (Interpretation, Id, Vec<(Id, Id)>),
        assessment: &mut Assessment,
        remaining: &mut usize,
    ) {
        let role = slot.role();
        let mut available = *remaining;
        let run = (|| -> Result<_> {
            let out = &assessment.trace.receipt;
            let mut reader = (self.evidence.horizon, &mut assessment.read_budget);
            let engine = self.engine(self.query.budget)?;
            let (mut interpretation, required) = science::synthesize(
                engine.reading(&mut reader),
                chain.last().map_or(id, |&(_, selected)| selected),
                out,
                &assessment.checked_arguments,
                &mut available,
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
            Ok(interpretation)
        })();
        match run {
            Ok(value) => {
                let out = &mut assessment.trace.receipt;
                out.pass(role, "interpreted the selected arguments", &[id]);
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
            Err(error) => assessment.trace.interpretation_error(role, id, error),
        }
    }
}

impl Trace {
    fn interpretation_error(&mut self, role: &str, id: Id, error: anyhow::Error) {
        let reason = error.downcast_ref::<Problem>().copied().unwrap_or(Invalid);
        self.coverage.record_limit(id, reason);
        let mut inputs = vec![id];
        inputs.extend(reason.input().filter(|input| *input != id));
        self.receipt.open(
            OpenTaskKey::new(role, None, &inputs).criterion(None, reason.code()),
            reason.code(),
        );
        self.receipt
            .check(role, Status::Unknown, reason.code(), &inputs);
    }
}

impl AssessmentCoverage {
    fn record_limit(&mut self, input: Id, problem: Problem) {
        match problem {
            Budget => self.step_budget.insert(input),
            Depth => self.depth_limit.insert(input),
            ByteBudget(source) => self.byte_budget.insert(source),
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
            if value.closed() {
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

    pub(super) fn warrant_error(
        &mut self,
        argument: Id,
        error: &anyhow::Error,
        reasons: &mut AssessmentCoverage,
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
