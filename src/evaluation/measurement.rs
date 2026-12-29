use super::{
    AssessmentCoverage, EvaluationContext, IntervalTest, Receipt, Status,
    correction::{
        LinkedCalibrationNotice, MeasurementUse, Notice, WithdrawalApplicability, WithdrawalChecks,
    },
    dependency_correction::{CorrectionImpact, DependencyCorrection},
};
use crate::store::Snapshot;
use crate::{
    profile::{Document, Kind},
    wire::Id,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const CALIBRATION_IDENTITY_CHECK: &str = "calibration event identity";

impl Receipt {
    fn calibration_identity(&mut self, notice: Id, signature: Id, identity: &BTreeSet<Id>) {
        let mut inputs = vec![notice, signature];
        inputs.extend(identity);
        self.check(
            CALIBRATION_IDENTITY_CHECK,
            Status::Pass,
            "admitted direct identity evidence under the recipient policy",
            &inputs,
        );
    }
}

#[derive(Default)]
struct CalibrationDecisions {
    linked: BTreeMap<Id, BTreeSet<Id>>,
    admitted: BTreeSet<(Id, Id, Id)>,
    excluded: BTreeSet<Id>,
}

impl CalibrationDecisions {
    fn at_signed_horizon(transcript: Option<&Receipt>, original: &Snapshot) -> Self {
        let mut decisions = Self::default();
        let Some(receipt) = transcript else {
            return decisions;
        };
        for check in &receipt.checks {
            let Some(id) = check.inputs.first() else {
                continue;
            };
            let applied = receipt.applicable_notices.contains(id);
            if check.test == CALIBRATION_IDENTITY_CHECK
                && check.status == Status::Pass
                && applied
                && let Some(signature) = check.inputs.get(1)
                && original.objects.contains(signature)
            {
                decisions.linked.entry(*id).or_default().insert(*signature);
            }
            if !receipt.horizon_complete
                || check.test != "notice authority"
                || !receipt.visible_notices.contains(id)
                || !check.inputs.iter().all(|id| original.objects.contains(id))
            {
                continue;
            }
            match (check.status, check.inputs.as_slice()) {
                (Status::Pass, &[id, signature, report]) if applied => {
                    decisions.admitted.insert((id, signature, report));
                }
                (Status::Fail, &[id]) if !applied => {
                    decisions.excluded.insert(id);
                }
                _ => {}
            }
        }
        decisions
    }
}

impl EvaluationContext<'_, '_> {
    /// A signed judgement may use a different calibration policy even at the same horizon.
    pub(super) fn calibration_requires_reassessment(
        &self,
        claim: &Document,
        signed_receipt: (Id, Option<&Receipt>),
        original: &Snapshot,
        lineage: &BTreeSet<Id>,
        assessment: &mut super::Assessment,
    ) -> Result<bool> {
        let (receipt, transcript) = signed_receipt;
        let out = &mut assessment.receipt;
        let withdrawals = &mut assessment.withdrawals;
        let keys = self.role_keys()?;
        let empty = BTreeSet::new();
        let trusted = keys.get("calibration").unwrap_or(&empty);
        let evidence = self.evidence;
        let decisions = CalibrationDecisions::at_signed_horizon(transcript, original);
        let mut pending = false;
        let mut uses = None;
        for &id in &self.evidence.inventory.notices {
            let doc = &self.evidence.inventory.documents[&id];
            let notice = Notice(doc);
            if !notice.in_scope(&claim.scope)
                || DependencyCorrection::is_correction(doc)
                || !doc.roles("calibration").any(|cal| lineage.contains(&cal))
            {
                continue;
            }
            let mut signatures = evidence
                .signatures(id, &doc.scope, "calibration", trusted)
                .peekable();
            let current = signatures.peek().copied();
            if current.is_none() {
                if !original.objects.contains(&id) {
                    continue;
                }
                if decisions.excluded.contains(&id) {
                    out.check("notice authority", Status::Fail,
                        "both policies excluded the calibration notice for lack of an admitted signature", &[id]);
                    continue;
                }
            }
            let uses = match &uses {
                Some(uses) => uses,
                None => uses.insert(self.delegated_calibration_uses(receipt, claim, lineage)?),
            };
            let mut applicable_uses = Vec::new();
            for calibration in doc.roles("calibration") {
                for coordinates in uses.get(&calibration).into_iter().flatten() {
                    let applies = notice.calibration_applies(&claim.scope, *coordinates)?;
                    if current.is_some() {
                        withdrawals.record_exclusion(id, calibration, !applies);
                    }
                    if applies {
                        applicable_uses.push((calibration, *coordinates));
                    }
                }
            }
            if applicable_uses.is_empty() {
                continue;
            }
            if let Some(signature) = current {
                let report = notice.calibration_evidence(applicable_uses, |source| {
                    self.doc(source, Kind::Occurrence)
                })?;
                out.applicable_notices.insert(id);
                if let Some(sig) =
                    signatures.find(|sig| decisions.admitted.contains(&(id, *sig, report)))
                {
                    out.check("notice authority", Status::Pass,
                        "recipient verified the calibration authority and evidence cited by the signed assessment",
                        &[id, sig, report]);
                    continue;
                }
                out.unknown(
                    "delegated calibration applicability",
                    "reassess with the calibration correction admitted by the recipient",
                    &[receipt, id, signature],
                );
            } else {
                out.unknown(
                    "delegated calibration applicability",
                    "reassess because the signed judgement lacks a matching calibration decision under the recipient policy",
                    &[receipt, id],
                );
            }
            pending = true;
        }
        let linked = self.linked_calibration_requires_reassessment(
            &decisions.linked,
            receipt,
            lineage,
            assessment,
        )?;
        Ok(pending || linked)
    }

    fn linked_calibration_requires_reassessment(
        &self,
        applied: &BTreeMap<Id, BTreeSet<Id>>,
        receipt: Id,
        lineage: &BTreeSet<Id>,
        assessment: &mut super::Assessment,
    ) -> Result<bool> {
        let out = &mut assessment.receipt;
        let coverage = &mut assessment.coverage_reasons;
        let evidence = self.evidence;
        let inventory = evidence.inventory;
        // Only measurement arguments in the delegated lineage establish actual use.
        let arguments: Vec<_> = lineage
            .iter()
            .copied()
            .filter(|id| {
                inventory
                    .documents
                    .get(id)
                    .is_some_and(|document| document.kind == Kind::Argument)
            })
            .collect();
        let mut pending = false;
        for &id in &inventory.notices {
            let notice = &inventory.documents[&id];
            if DependencyCorrection::is_correction(notice) {
                continue;
            }
            let previous = applied.get(&id);
            let mut uses = self.calibration_identities.affected_uses(
                &evidence,
                id,
                notice,
                arguments.iter().copied(),
                evidence.horizon.member_count(),
                previous,
            )?;
            if !uses.unknown.is_empty() {
                coverage.unresolved_notice.insert(id);
            }
            coverage.include_premises(&uses.evidence);
            let mut frontier = BTreeSet::new();
            let witnesses = std::mem::take(&mut uses.witnesses);
            let uses = uses.collect_into(&mut frontier);
            let applies = !uses.is_empty();
            let mut same_authority = true;
            for (target, (signature, proof)) in witnesses {
                out.calibration_identity(id, signature, &proof.inputs);
                assessment.withdrawals.record_exclusion(
                    id,
                    target,
                    !applies && frontier.is_empty(),
                );
                same_authority &= previous.is_some_and(|ids| ids.contains(&signature));
            }
            if applies {
                out.applicable_notices.insert(id);
            }
            if !frontier.is_empty() || previous.is_some() != applies || (applies && !same_authority)
            {
                out.frontier.extend(frontier);
                let mut inputs = vec![receipt, id];
                inputs.extend(uses);
                out.unknown(
                    "delegated calibration applicability",
                    "delegated receipt requires reassessment of a linked calibration notice",
                    &inputs,
                );
                pending = true;
            }
        }
        Ok(pending)
    }

    /// Follow the scientific inputs of the judgement. The inventory of visible notices
    /// and earlier receipts can also mention calibrations from unrelated studies.
    fn delegated_calibration_uses<'a>(
        &'a self,
        receipt: Id,
        claim: &'a Document,
        lineage: &BTreeSet<Id>,
    ) -> Result<BTreeMap<Id, Vec<MeasurementUse<'a>>>> {
        let mut uses = BTreeMap::<_, Vec<_>>::new();
        crate::store::reachable([receipt], |id, pending| {
            if !id.is_record() || !lineage.contains(&id) {
                return Ok(());
            }
            let doc = self
                .evidence
                .inventory
                .documents
                .get(&id)
                .context("calibration dependency is unavailable")?;
            match doc.kind {
                Kind::Calibration => {
                    uses.entry(id)
                        .or_default()
                        .push(MeasurementUse::coordinates(claim));
                }
                Kind::Argument if doc.calibrated() => {
                    let cal_id = doc.one("calibration")?;
                    let calibration = self.doc(cal_id, Kind::Calibration)?;
                    let coordinates = MeasurementUse::calibration_use(doc, Some(calibration));
                    coordinates.required()?;
                    uses.entry(cal_id).or_default().push(coordinates);
                }
                Kind::Notice | Kind::Policy | Kind::Attestation => {}
                _ => pending.extend(
                    doc.inputs
                        .iter()
                        .filter(|edge| doc.is_premise(edge))
                        .map(|edge| edge.target),
                ),
            }
            Ok(())
        })?;
        Ok(uses)
    }

    fn correction_warrant_intact(
        &self,
        [id, signature, report]: [Id; 3],
        impacts: &mut Vec<CorrectionImpact>,
        measurement: MeasurementUse<'_>,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
        coverage: &mut AssessmentCoverage,
    ) -> Result<bool> {
        out.check(
            "notice authority",
            Status::Pass,
            "verified Ed25519 signature and matching laboratory evidence",
            &[id, signature, report],
        );
        // A correction is discovered at the notice horizon, outside the original argument.
        // Its warrant includes the laboratory evidence and the attestation actually used.
        let premises = self.evidence.horizon.evidence_walk(
            &[id, signature],
            self.evidence.horizon.member_count(),
            |_, _| false,
        );
        out.frontier.extend(premises.frontier.keys());
        if !premises.frontier.is_empty() {
            coverage.include_premises(&premises);
            out.unknown(
                "calibration correction",
                "correction has missing or restricted inputs",
                &[id, report],
            );
            return Ok(false);
        }
        let report_blocked =
            self.corrections_block(report, &premises, impacts, out, withdrawals)?;
        let report_challenged = self.challenged(
            &self.evidence.inventory.documents[&id].scope,
            &premises.visited,
            |_| [measurement],
            out,
            withdrawals,
        )?;
        Ok(!report_blocked && !report_challenged)
    }

    fn applicable(
        &self,
        target: Id,
        measurement: MeasurementUse<'_>,
        scope: &str,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
        coverage: &mut AssessmentCoverage,
    ) -> Result<Vec<Id>> {
        let direct_keys = self.trusted("calibration");
        let mut branches = Vec::new();
        let mut correction_applies = false;
        for &id in &self.evidence.inventory.notices {
            let n = &self.evidence.inventory.documents[&id];
            out.visible_notices.insert(id);
            if DependencyCorrection::is_correction(n) {
                continue;
            }
            let notice = Notice(n);
            let linked = if n.roles("calibration").any(|candidate| target == candidate) {
                None
            } else {
                let Some(other) = LinkedCalibrationNotice::parse(n) else {
                    continue;
                };
                let Some(identity) = self
                    .calibration_identities
                    .by_source
                    .get(&other.source)
                    .and_then(|recipients| recipients.get(scope))
                else {
                    continue;
                };
                if identity.recipient != target
                    || identity.source_scope != n.scope
                    || !measurement.matches_mode(&identity.mode)
                {
                    continue;
                }
                Some((other, identity))
            };
            let (role, trusted) = match &linked {
                Some((source, _)) => (
                    source.signature_role(),
                    self.calibration_identities.foreign_keys.get(&n.scope),
                ),
                None => ("calibration", direct_keys.as_ref().ok().copied()),
            };
            let mut signatures = trusted
                .into_iter()
                .flat_map(|keys| self.evidence.signatures(id, &n.scope, role, keys));
            let first = signatures.next();
            if first.is_none() && (linked.is_some() || notice.in_scope(scope)) {
                let reason = match (&linked, &direct_keys) {
                    (Some(_), _) => "no admitted source calibration signature".into(),
                    (_, Err(error)) => error.to_string(),
                    _ => "no admissible calibration signature".into(),
                };
                out.check("notice authority", Status::Fail, &reason, &[id]);
                continue;
            }
            let applicability = if let Some((source, _)) = &linked {
                source.applicability(measurement)
            } else if notice.calibration_applies(scope, measurement)? {
                WithdrawalApplicability::Applies
            } else {
                if first.is_some() {
                    withdrawals.record_exclusion(id, target, true);
                }
                out.check(
                    "notice applicability",
                    Status::NotApplicable,
                    "outside effective scope, mode or event interval",
                    &[id],
                );
                continue;
            };
            let first = first.context("no admissible calibration signature")?;
            let mut impacts = Vec::new();
            // The linked identity check must name the actual witness, even
            // when the subsequent laboratory evidence check fails.
            let mut alternatives = Vec::new();
            let mut signatures = signatures.peekable();
            let accepted = if matches!(applicability, WithdrawalApplicability::Applies)
                && linked.as_ref().is_none_or(|(source, _)| !source.withdrawal)
                && signatures.peek().is_some()
                && let Ok(report) = n.one("evidence")
            {
                std::iter::once(first).chain(signatures).find_map(|sig| {
                    let mut trace = Receipt::default();
                    let mut uses = WithdrawalChecks::default();
                    if matches!(
                        self.correction_warrant_intact(
                            [id, sig, report],
                            &mut impacts,
                            measurement,
                            &mut trace,
                            &mut uses,
                            &mut AssessmentCoverage::default()
                        ),
                        Ok(true)
                    ) {
                        Some((sig, trace, uses))
                    } else {
                        if sig != first {
                            alternatives.push(sig);
                        }
                        None
                    }
                })
            } else {
                None
            };
            withdrawals.record(id, target, &applicability);
            let source_calibration = if let Some((source, identity)) = linked {
                let signature = accepted.as_ref().map_or(first, |w| w.0);
                out.calibration_identity(id, signature, &identity.inputs);
                match applicability {
                    WithdrawalApplicability::Excluded => {
                        out.check(
                            "notice applicability",
                            Status::NotApplicable,
                            "outside effective mode or event interval for the linked calibration",
                            &[id, target],
                        );
                        continue;
                    }
                    WithdrawalApplicability::Unknown(error) => return Err(error),
                    WithdrawalApplicability::Applies if source.withdrawal => {
                        source
                            .verify_evidence([measurement], |id| self.doc(id, Kind::Occurrence))?;
                        out.applicable_notices.insert(id);
                        out.check(
                            "notice authority",
                            Status::Pass,
                            "verified source calibration withdrawal",
                            &[id, signature],
                        );
                        bail!("linked calibration withdrawn for this use");
                    }
                    WithdrawalApplicability::Applies => source.source,
                }
            } else {
                target
            };
            let report = notice
                .calibration_evidence([(source_calibration, measurement)], |id| {
                    self.doc(id, Kind::Occurrence)
                })?;
            out.applicable_notices.insert(id);
            correction_applies = true;
            if let Some((_, trace, uses)) = accepted {
                out.include_notices(trace);
                withdrawals.merge(uses);
                branches.push(id);
            } else {
                // A sole signer needs no selection. When all fail, preserve
                // the complete diagnostics and coverage of every failed route.
                for sig in std::iter::once(first).chain(alternatives) {
                    if self.correction_warrant_intact(
                        [id, sig, report],
                        &mut impacts,
                        measurement,
                        out,
                        withdrawals,
                        coverage,
                    )? {
                        branches.push(id);
                        break;
                    }
                }
            }
        }
        ensure!(
            !correction_applies || !branches.is_empty(),
            "no applicable calibration correction retains its warrant"
        );
        Ok(branches)
    }

    /// Resolve corrections once, under the recipient's authority and at this
    /// horizon. The program can observe a case, but cannot select one.
    pub(super) fn calibration_cases(
        &self,
        claim: &Document,
        argument: &Document,
        observations: Option<&crate::science::ObservationRoles>,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
        coverage: &mut AssessmentCoverage,
    ) -> Result<Vec<Id>> {
        let Some(id) = argument.optional("calibration")? else {
            return Ok(Vec::new());
        };
        let original = self.doc(id, Kind::Calibration)?;
        let coordinates = MeasurementUse::calibration_use(argument, Some(original));
        let (_, event) = coordinates.required()?;
        let [first, last] = original.field::<[i64; 2]>("interval")?;
        ensure!(
            original.scope == claim.scope
                && coordinates.agrees_with(original)
                && coordinates.agrees_with(claim)
                && coordinates.agrees_with(argument)
                && (first..=last).contains(&event),
            "calibration out of scope"
        );
        for edge in &argument.inputs {
            ensure!(edge.qualifier.is_empty(), crate::science::Problem::Invalid);
            if edge.role == "claim"
                || edge.role == crate::science::RULE_ROLE
                || edge.role == "calibration"
            {
                continue;
            }
            let doc = self
                .evidence
                .inventory
                .documents
                .get(&edge.target)
                .context(crate::science::Problem::Unavailable(edge.target))?;
            let signal = observations.is_some_and(|roles| roles.auxiliary(argument, edge))
                && doc.unmeasured_signal();
            ensure!(
                doc.same_context(claim)
                    && (signal || coordinates.agrees_with(doc))
                    && doc.roles("calibration").all(|cal| cal == id),
                crate::science::Problem::OutsideScope
            );
        }
        let cases = self.applicable(id, coordinates, &claim.scope, out, withdrawals, coverage)?;
        ensure!(
            cases.iter().all(
                |notice| self.evidence.inventory.documents[notice].text_field("unit")
                    == original.text_field("unit")
            ),
            "correction and original units disagree"
        );
        Ok(cases)
    }
}

impl IntervalTest {
    pub(super) fn display_claim(claim: &Document) -> String {
        let Ok(rule) = claim
            .field::<crate::science::Comparison>("compare")
            .and_then(|c| c.resolve(claim))
        else {
            return "Unrecognized measurement proposition".into();
        };
        let unit = claim.text_field("unit").unwrap_or("");
        let quantity = if claim.score_only() {
            "The scoring hull"
        } else {
            "The measured value"
        };
        let relation = match (claim.score_only(), rule) {
            (true, Self::Above(t)) => format!("lies entirely above {t} {unit}"),
            (false, Self::Above(t)) => format!("exceeds {t} {unit}"),
            (_, Self::Within([a, b])) => format!("lies within [{a}, {b}] {unit}, inclusive"),
        };
        let mut text = format!("{quantity} {relation}");
        if let Some(mode) = claim.text_field("mode") {
            text.push_str(&format!(" in {mode} mode"));
        }
        if let Some(event) = claim.fields.get("event").and_then(Value::as_i64) {
            text.push_str(&format!(" at event {event}"));
        }
        text.push('.');
        text
    }

    pub(super) fn score(&self, hull: [i128; 2]) -> Status {
        if self.test(hull, true) == Some(true) {
            Status::Pass
        } else {
            Status::Fail
        }
    }
}
