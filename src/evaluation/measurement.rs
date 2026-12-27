use super::{
    AssessmentCoverage, CALIBRATION_IDENTITY_CHECK, EvaluationContext, IntervalTest, Receipt,
    Status,
    correction::{
        LinkedCalibrationNotice, MeasurementUse, Notice, WithdrawalApplicability, WithdrawalChecks,
    },
    dependency_correction::{CorrectionImpact, DependencyCorrection},
};
use crate::store::{Closure, Snapshot};
use crate::{
    profile::{Document, Kind},
    wire::Id,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct CalibrationDecisions {
    admitted: BTreeSet<(Id, Id, Id)>,
    excluded: BTreeSet<Id>,
}

impl CalibrationDecisions {
    fn at_signed_horizon(transcript: Option<&Receipt>, original: &Snapshot) -> Self {
        let mut decisions = Self::default();
        let Some(receipt) = transcript.filter(|t| t.horizon_complete) else {
            return decisions;
        };
        for check in &receipt.checks {
            if check.test != "notice authority"
                || !check.inputs.iter().all(|id| original.objects.contains(id))
            {
                continue;
            }
            match (check.status, check.inputs.as_slice()) {
                (Status::Pass, &[id, signature, report])
                    if receipt.visible_notices.contains(&id)
                        && receipt.applicable_notices.contains(&id) =>
                {
                    decisions.admitted.insert((id, signature, report));
                }
                (Status::Fail, &[id])
                    if receipt.visible_notices.contains(&id)
                        && !receipt.applicable_notices.contains(&id) =>
                {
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
        lineage: &Closure,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
    ) -> Result<bool> {
        let (receipt, transcript) = signed_receipt;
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
                || !doc
                    .roles("calibration")
                    .any(|cal| lineage.visited.contains(&cal))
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
                None => uses.insert(self.delegated_calibration_uses(receipt, claim)?),
            };
            let mut applicable_uses = Vec::new();
            for calibration in doc.roles("calibration") {
                for coordinates in uses.get(&calibration).into_iter().flatten() {
                    let applies = notice.calibration_applies(&claim.scope, *coordinates)?;
                    if current.is_some() {
                        withdrawals.record_calibration(id, calibration, applies);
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
        Ok(pending)
    }

    /// Follow the scientific inputs of the judgement. The inventory of visible notices
    /// and earlier receipts can also mention calibrations from unrelated studies.
    fn delegated_calibration_uses<'a>(
        &'a self,
        receipt: Id,
        claim: &'a Document,
    ) -> Result<BTreeMap<Id, Vec<MeasurementUse<'a>>>> {
        let mut uses = BTreeMap::<_, Vec<_>>::new();
        let mut seen = BTreeSet::new();
        let mut pending = vec![receipt];
        while let Some(id) = pending.pop() {
            if !id.is_record() || !seen.insert(id) {
                continue;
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
                        .push(MeasurementUse::from_claim(claim));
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
                        .filter(|edge| {
                            doc.is_premise(edge) && !(edge.role == "reading" && doc.recorded_only())
                        })
                        .map(|edge| edge.target),
                ),
            }
        }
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
        // A correction is discovered at the notice horizon, outside the original argument.
        // Its warrant includes the laboratory evidence and the attestation actually used.
        let walk = self.evidence.horizon.evidence_walk(
            &[id, signature],
            self.evidence.horizon.member_count(),
            |_, _| false,
        );
        let premises = &walk.closure;
        out.frontier.extend(premises.frontier.keys());
        if !premises.frontier.is_empty() {
            coverage.include_premises(&walk);
            out.unknown(
                "calibration correction",
                "correction has missing or restricted inputs",
                &[id, report],
            );
            return Ok(false);
        }
        let report_blocked = self.corrections_block(report, premises, impacts, out, withdrawals)?;
        let report_challenged = self.challenged(
            &self.evidence.inventory.documents[&id].scope,
            &premises.visited,
            |_| measurement,
            out,
            withdrawals,
        )?;
        Ok(!report_blocked && !report_challenged)
    }

    fn calibration_witnesses(
        &self,
        id: Id,
        notice: &Document,
        first: Id,
        alternatives: impl Iterator<Item = Id>,
        measurement: MeasurementUse<'_>,
        impacts: &mut Vec<CorrectionImpact>,
    ) -> (Id, Vec<Id>) {
        let mut alternatives = alternatives.peekable();
        if alternatives.peek().is_none() {
            return (first, Vec::new());
        }
        let Ok(report) = notice.one("evidence") else {
            return (first, Vec::new());
        };
        // One intact witness suffices. If every path fails, the receipt needs
        // the reasons for rejecting all the attestations that could support it.
        let mut rejected = Vec::new();
        for signature in std::iter::once(first).chain(alternatives) {
            if matches!(
                self.correction_warrant_intact(
                    [id, signature, report],
                    impacts,
                    measurement,
                    &mut Receipt::default(),
                    &mut WithdrawalChecks::default(),
                    &mut AssessmentCoverage::default()
                ),
                Ok(true)
            ) {
                return (signature, Vec::new());
            }
            if signature != first {
                rejected.push(signature);
            }
        }
        (first, rejected)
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
        let evidence = self.evidence;
        let keys = self.role_keys();
        let mut branches = BTreeSet::new();
        let mut correction_applies = false;
        for &id in &self.evidence.inventory.notices {
            let n = &self.evidence.inventory.documents[&id];
            out.visible_notices.insert(id);
            if DependencyCorrection::is_correction(n) {
                continue;
            }
            let direct = n.roles("calibration").any(|candidate| target == candidate);
            let mut impacts = Vec::new();
            let ((signature, alternatives), source_calibration) = if direct {
                let notice = Notice(n);
                let trusted = keys.as_ref().ok().and_then(|keys| keys.get("calibration"));
                let mut signatures = trusted
                    .into_iter()
                    .flat_map(|keys| evidence.signatures(id, &n.scope, "calibration", keys));
                let first = signatures.next();
                if first.is_none() && notice.in_scope(scope) {
                    let reason = match &keys {
                        Err(error) => error.to_string(),
                        Ok(_) if trusted.is_none() => "no admitted authority for role".into(),
                        Ok(_) => "no admissible calibration signature".into(),
                    };
                    out.check("notice authority", Status::Fail, &reason, &[id]);
                    continue;
                }
                let applies = notice.calibration_applies(scope, measurement)?;
                if first.is_some() {
                    withdrawals.record_calibration(id, target, applies);
                }
                if !applies {
                    out.check(
                        "notice applicability",
                        Status::NotApplicable,
                        "outside effective scope, mode or event interval",
                        &[id],
                    );
                    continue;
                }
                let first = first.context("no admissible calibration signature")?;
                (
                    self.calibration_witnesses(id, n, first, signatures, measurement, &mut impacts),
                    target,
                )
            } else {
                let Some(linked_notice) = LinkedCalibrationNotice::parse(n) else {
                    continue;
                };
                let Some((_, identity)) = self
                    .calibration_identities
                    .recipients_for(linked_notice.source)
                    .find(|(recipient, proof)| {
                        target == *recipient
                            && proof.recipient_scope == scope
                            && proof.source_scope == n.scope
                            && measurement.matches_mode(&proof.mode)
                    })
                else {
                    continue;
                };
                let mut signatures = self
                    .calibration_identities
                    .correction_keys(&n.scope)
                    .into_iter()
                    .flat_map(|keys| {
                        evidence.signatures(id, &n.scope, linked_notice.signature_role(), keys)
                    });
                let Some(first) = signatures.next() else {
                    out.check(
                        "notice authority",
                        Status::Fail,
                        "no admitted source calibration signature",
                        &[id],
                    );
                    continue;
                };
                let applicability = linked_notice.applicability(measurement);
                let (sig, alternatives) =
                    if matches!(applicability, WithdrawalApplicability::Applies)
                        && !linked_notice.withdrawal
                    {
                        self.calibration_witnesses(
                            id,
                            n,
                            first,
                            signatures,
                            measurement,
                            &mut impacts,
                        )
                    } else {
                        (first, Vec::new())
                    };
                let mut inputs = vec![id, sig];
                inputs.extend(&identity.inputs);
                out.check(
                    CALIBRATION_IDENTITY_CHECK,
                    Status::Pass,
                    "admitted direct identity evidence under the recipient policy",
                    &inputs,
                );
                withdrawals.record(id, &[target], &applicability);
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
                    WithdrawalApplicability::Applies if linked_notice.withdrawal => {
                        linked_notice
                            .verify_evidence([measurement], |id| self.doc(id, Kind::Occurrence))?;
                        out.applicable_notices.insert(id);
                        out.check(
                            "notice authority",
                            Status::Pass,
                            "verified source calibration withdrawal",
                            &[id, sig],
                        );
                        bail!("linked calibration withdrawn for this use");
                    }
                    WithdrawalApplicability::Applies => {}
                }
                ((sig, alternatives), linked_notice.source)
            };
            let report = Notice(n)
                .calibration_evidence([(source_calibration, measurement)], |id| {
                    self.doc(id, Kind::Occurrence)
                })?;
            out.applicable_notices.insert(id);
            correction_applies = true;
            for sig in std::iter::once(signature).chain(alternatives) {
                let inputs = [id, sig, report];
                out.check(
                    "notice authority",
                    Status::Pass,
                    "verified Ed25519 signature and matching laboratory evidence",
                    &inputs,
                );
                if self.correction_warrant_intact(
                    inputs,
                    &mut impacts,
                    measurement,
                    out,
                    withdrawals,
                    coverage,
                )? {
                    branches.insert(id);
                    break;
                }
            }
        }
        ensure!(
            !correction_applies || !branches.is_empty(),
            "no applicable calibration correction retains its warrant"
        );
        Ok(branches.into_iter().collect())
    }

    /// Resolve corrections once, under the recipient's authority and at this
    /// horizon. The program can observe a case, but cannot select one.
    pub(super) fn calibration_cases(
        &self,
        claim: &Document,
        argument: &Document,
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
            ensure!(
                doc.same_context(claim)
                    && coordinates.agrees_with(doc)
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
