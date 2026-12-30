//! Recipient checks on signed assessments. A standing, a cited computation
//! and an instruction to reproduce a typed interpretation confer different rights.
use super::{
    AdmittedCorrection, ArgumentEvidence, Assessment, CorrectionImpact, EvaluationContext,
    EvidenceView, Grants, MeasurementUse, Method, ReceiptBranch, SourceUse, Status, Trace,
    WarrantBasis,
    argument_evidence::CaseWarrant,
    measurement::CALIBRATION_IDENTITY_CHECK,
    outcomes::DelegatedCases,
    replay::ReportedAssessment,
    usage::{ASSESSOR, active_inputs},
};
use crate::prelude::*;
use crate::{
    profile::PROFILE_ID,
    science::{self, Interpretation, Problem::*, Synthesis},
    store::{Closure, InventoryReader, ReadBudget, Snapshot},
};
use std::{collections::btree_map::Entry, rc::Rc};

impl ReportedAssessment {
    fn issuer<'a>(
        &self,
        context: &'a EvaluationContext<'_, '_>,
    ) -> Result<(&'a Document, Rc<Grants>)> {
        let policy = context.doc(self.scope.policy, Kind::Policy)?;
        Ok((policy, Grants::read(policy)?))
    }

    /// An external verdict can carry a standing alone. A native verdict
    /// keeps its exact query scope attached throughout recipient checks.
    pub(super) fn delegated(document: &Document) -> Result<Option<Self>> {
        let report = Self::read(document)?;
        let prior = report.as_ref().map(|r| &r.receipt);
        ensure!(
            prior.is_none_or(|r| r.judgment.is_none()),
            "typed judgment has no delegated standing"
        );
        ensure!(
            !document.score_only()
                || prior.is_some_and(
                    |r| r.horizon_complete && r.branches.iter().any(|b| b.score().is_some())
                ),
            "a forecast requires a complete native computation"
        );
        Ok(report)
    }
}

/// The signed decision and the inventory that supplied its authority witnesses.
/// Only the recipient decides whether any of these observations still applies.
pub(super) struct SignedEvidence {
    pub(super) id: Id,
    pub(super) original: Snapshot,
    pub(super) report: Option<ReportedAssessment>,
    pub(super) linked: BTreeMap<Id, IdSet>,
    pub(super) admitted: BTreeSet<(Id, Id, Id)>,
    pub(super) excluded: IdSet,
    corrections: BTreeSet<(Id, Id)>,
}

impl SignedEvidence {
    pub(super) fn read(
        view: &EvaluationContext<'_, '_>,
        id: Id,
        record: &Document,
        accepted: impl FnOnce(),
    ) -> Result<Self> {
        let report = ReportedAssessment::delegated(record)?;
        // This check precedes the attempt to load the original inventory.
        accepted();
        let head = record.one("snapshot")?;
        let mut decisions = Self {
            id,
            original: view.evidence.horizon.linked_snapshot(head)?,
            report,
            linked: BTreeMap::new(),
            admitted: BTreeSet::new(),
            excluded: IdSet::new(),
            corrections: BTreeSet::new(),
        };
        let Some(receipt) = decisions.report.as_ref().map(|r| &r.receipt) else {
            return Ok(decisions);
        };
        let original = &decisions.original;
        for check in &receipt.checks {
            let inputs = check.inputs.as_slice();
            let accounted = |id| {
                receipt.horizon_complete
                    && receipt.visible_notices.contains(id)
                    && inputs.iter().all(|i| original.objects.contains(i))
            };
            let applied = &receipt.applicable_notices;
            match (check.test.as_str(), check.status, inputs) {
                ("input correction authority", Status::Pass, &[id, signature])
                    if !receipt.argument_evidence.is_empty()
                        && accounted(&id)
                        && applied.contains(&id) =>
                {
                    decisions.corrections.insert((id, signature));
                }
                (CALIBRATION_IDENTITY_CHECK, Status::Pass, [id, sig, ..])
                    if applied.contains(id) && original.objects.contains(sig) =>
                {
                    decisions.linked.entry(*id).or_default().insert(*sig);
                }
                ("notice authority", Status::Pass, &[id, signature, report])
                    if accounted(&id) && applied.contains(&id) =>
                {
                    decisions.admitted.insert((id, signature, report));
                }
                ("notice authority", Status::Fail, [id])
                    if accounted(id) && !applied.contains(id) =>
                {
                    decisions.excluded.insert(*id);
                }
                _ => {}
            }
        }
        Ok(decisions)
    }

    /// A signed prior decision can exclude a correction from a new walk only
    /// under the same policy. Final reliance still needs a surviving signature.
    pub(super) fn prior(view: &EvaluationContext<'_, '_>, argument: &Document) -> Option<Self> {
        if argument.argument_method()? != Method::Delegated {
            return None;
        }
        let id = argument.one(ASSESSOR.input).ok()?;
        let document = view.doc(id, Kind::Assessment).ok()?;
        if !document.has_transcript() || document.one("policy").ok()? != view.query.policy {
            return None;
        }
        let role = ASSESSOR.signer;
        view.evidence
            .signatures(id, &document.scope, role, view.trusted(role).ok()?)
            .next()?;
        Self::read(view, id, document, || {}).ok()
    }

    pub(super) fn covers(
        &self,
        entry: &AdmittedCorrection<'_>,
        view: &EvidenceView<'_, '_>,
        argument: Id,
        premises: &Closure,
    ) -> Result<bool> {
        if !self.corrections.contains(&(entry.id, entry.signature)) {
            return Ok(false);
        }
        // A complete native report binds the exact arguments and witness pairs.
        // Every other premise still needs checking at the new horizon.
        let impact =
            entry
                .correction
                .exposure_where(view, &[argument], premises, |owner, edge| {
                    owner != self.id || !matches!(edge.role.as_str(), "argument" | "source-witness")
                })?;
        Ok(impact == CorrectionImpact::Outside)
    }
}

impl EvaluationContext<'_, '_> {
    /// Only the receiver can admit an assessor and resolve current challenges.
    pub(super) fn signed_assessment(
        &self,
        argument: &Document,
        usage: MeasurementUse<'_>,
        trace: &mut Trace,
    ) -> Result<(Id, &Document, Id)> {
        let (id, receipt) = self.delegated_assessment(argument)?;
        let signature =
            self.warrant_signature(id, &self.claim.scope, ASSESSOR.signer, usage, trace)?;
        Ok((id, receipt, signature))
    }

    fn delegated_assessment(&self, argument: &Document) -> Result<(Id, &Document)> {
        let claim = &self.claim;
        let id = argument.one(ASSESSOR.input)?;
        let receipt = self.doc(id, Kind::Assessment)?;
        ensure!(
            self.targets_claim(receipt)?
                && (!receipt.has_transcript()
                    || receipt
                        .links(crate::science::RULE_ROLE)
                        .eq(claim.science_rules()))
                && receipt.score_only() == claim.score_only()
                && receipt.field::<&str>("predicate")? == claim.field::<&str>("predicate")?,
            "delegated receipt target mismatch"
        );
        Ok((id, receipt))
    }

    /// Reuse a local result only after checking the issuer's application and
    /// resource grants. The preceding diagnostic branches are evidence too.
    fn same_computation(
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

    /// A historical signature attests to the recorded decision. Reuse of a native
    /// computation also requires the current rule to establish the same result.
    pub(super) fn check_forwarded_bindings(
        &self,
        report: &ReportedAssessment,
        bytes: &mut ReadBudget,
    ) -> Result<BTreeSet<SourceUse>> {
        let claim = &self.claim;
        let mut delegated = BTreeMap::new();
        let mut computed = BTreeMap::new();
        let mut sources = BTreeSet::new();
        let mut remaining = self.query.budget;
        let mut pending = Vec::new();
        let mut current = None;
        let mut issuers = BTreeMap::new();
        loop {
            let signed = current.as_ref().unwrap_or(report);
            for view in signed.receipt.arguments() {
                let view = view?;
                let proof = view.proof;
                let scores = view.has_score();
                if !scores && proof.is_open() {
                    continue;
                }
                let id = proof.argument;
                let arg = self.doc(id, Kind::Argument)?;
                ensure!(
                    self.targets_claim(arg)?,
                    "recorded argument targets another claim; reassess"
                );
                let method = arg.require_argument_method()?;
                ensure!(
                    !scores || matches!(method, Method::DefinedRule | Method::Delegated),
                    "a disclosed forecast requires direct verification"
                );
                ensure!(
                    proof.method.as_deref() == arg.argument_method_name()
                        && proof.basis == method.basis(),
                    "recorded warrant misidentifies the method or its basis"
                );
                let verify = |warrant: &CaseWarrant| -> Result<()> {
                    let score = claim.score_only();
                    ensure!(
                        proof.result == (!score).then_some(warrant.result)
                            && proof.conditional_result
                                == warrant.conditional_result.filter(|_| !score),
                        "recorded warrant differs from the checked evidence; reassess"
                    );
                    Ok(())
                };
                // Traverse each signed assessment once. Even when two
                // arguments share it, verify both attributions.
                if method == Method::Delegated {
                    let (key, record) = self.delegated_assessment(arg)?;
                    let (warrant, cases) = match delegated.entry(key) {
                        Entry::Occupied(entry) => entry.into_mut(),
                        Entry::Vacant(slot) => {
                            let nested = ReportedAssessment::delegated(record)?;
                            let cases = DelegatedCases::project(claim, record, nested.as_ref())?;
                            pending.extend(nested);
                            slot.insert(cases)
                        }
                    };
                    verify(warrant)?;
                    cases.check(view)?;
                    continue;
                }
                ensure!(
                    method != Method::Custom,
                    "unknown recorded warrant; reassess"
                );
                if let Entry::Vacant(slot) = computed.entry(id) {
                    self.check_claim_bindings(method, arg)?;
                    if method != Method::DefinedRule {
                        slot.insert(None);
                        continue;
                    }
                    let mut trace = Trace::default();
                    let mut local = ArgumentEvidence::new(id, Some(arg), false, &trace.receipt);
                    let (warrant, requirements) = self
                        .defined_rule(
                            arg,
                            self.bind_rule(arg, id, remaining),
                            &mut local,
                            &mut trace,
                            bytes,
                            Some(&mut remaining),
                        )
                        .context("reassess the recorded scientific warrant")?;
                    slot.insert(Some((
                        warrant,
                        local.sources,
                        trace.receipt.branches,
                        requirements,
                    )));
                }
                let Some((warrant, expected, reports, requirements)) = &computed[&id] else {
                    continue;
                };
                verify(warrant)?;
                let grants = match issuers.entry(signed.scope.policy) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => entry.insert(signed.issuer(self)?.1),
                };
                ensure!(
                    self.same_computation(
                        id,
                        grants,
                        requirements,
                        self.query.budget,
                        view.branches,
                        reports
                    )?,
                    if claim.report_rule() {
                        "delegated report differs from the signed observation"
                    } else {
                        "recorded computation differs from the checked evidence; reassess"
                    }
                );
                ensure!(
                    proof.sources == *expected,
                    "recorded calculation cites other sources"
                );
                sources.extend(expected);
            }
            current = pending.pop();
            if current.is_none() {
                break;
            }
        }
        Ok(sources)
    }

    pub(super) fn verify_interpretation(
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
        let scope = &report.scope;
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
        let deps = &report.receipt.dependencies;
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
        let (issuer, grants) = report.issuer(self)?;
        let mut r = report.receipt;
        let deps = &r.dependencies;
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
        // Preserve the order of diagnostics. A later issuer failure takes
        // precedence over a mismatch in the submitted argument metadata.
        let mut same_attribution = true;
        let evidence = std::mem::take(&mut r.argument_evidence);
        for (mut proof, local) in evidence.into_iter().zip(checked.arguments()) {
            let prior = proof.in_receipt(&r)?;
            let local = local?;
            if local.proof.basis == Some(WarrantBasis::Computed) {
                let id = local.proof.argument;
                let required = arguments.get(&id).context(ConclusionMismatch)?;
                ensure!(
                    self.same_computation(
                        id,
                        &grants,
                        required,
                        limit,
                        prior.branches,
                        local.branches
                    )?,
                    ConclusionMismatch
                );
            } else {
                ensure!(prior.branches == local.branches, ConclusionMismatch);
            }
            // Whole-query checks before the arguments can have different offsets.
            ensure!(
                prior.checks == local.checks
                    && local
                        .checks
                        .iter()
                        .flat_map(|c| &c.inputs)
                        .all(|id| deps.contains(id)),
                ConclusionMismatch
            );
            proof.checks = local.proof.checks.clone();
            same_attribution &= &proof == local.proof;
        }
        ensure!(same_attribution, ConclusionMismatch);
        Ok(())
    }
}
