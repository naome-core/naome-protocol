use super::{
    EvaluationContext, IntervalTest, Receipt, Status, Trace,
    correction::{Notice, WithdrawalApplicability},
    dependency_correction::{CorrectionImpact, DependencyCorrection},
    usage::MeasurementUse,
};
use crate::prelude::*;
use crate::science::Problem;
use crate::store::Snapshot;
use serde_json::Value;

const CALIBRATION_IDENTITY_CHECK: &str = "calibration event identity";

impl Receipt {
    fn calibration_identity(&mut self, notice: Id, signature: Id, identity: &IdSet) {
        let mut inputs = vec![notice, signature];
        inputs.extend(identity);
        self.pass(
            CALIBRATION_IDENTITY_CHECK,
            "admitted direct identity evidence under the recipient policy",
            &inputs,
        );
    }
}

#[derive(Default)]
struct CalibrationDecisions {
    linked: BTreeMap<Id, IdSet>,
    admitted: BTreeSet<(Id, Id, Id)>,
    excluded: IdSet,
}

impl CalibrationDecisions {
    fn at_signed_horizon(transcript: Option<&Receipt>, original: &Snapshot) -> Self {
        let mut decisions = Self::default();
        let Some(receipt) = transcript else {
            return decisions;
        };
        for check in &receipt.checks {
            let inputs = check.inputs.as_slice();
            let accounted = |id| {
                receipt.horizon_complete
                    && receipt.visible_notices.contains(id)
                    && inputs.iter().all(|i| original.objects.contains(i))
            };
            let applied = &receipt.applicable_notices;
            match (check.test.as_str(), check.status, inputs) {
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
        decisions
    }
}

impl EvaluationContext<'_, '_> {
    fn calibration_notices(&self) -> impl Iterator<Item = (Id, Notice<'_>)> {
        let inventory = self.evidence.inventory;
        inventory.notices.iter().filter_map(|&id| {
            let doc = &inventory.documents[&id];
            (!DependencyCorrection::is_correction(doc)).then_some((id, Notice(doc)))
        })
    }

    /// A signed judgement may use a different calibration policy even at the same horizon.
    pub(super) fn calibration_requires_reassessment(
        &self,
        signed_receipt: (Id, Option<&Receipt>),
        original: &Snapshot,
        lineage: &IdSet,
        trace: &mut Trace,
    ) -> Result<bool> {
        let (receipt, transcript) = signed_receipt;
        let trusted = self.role_keys()?.get("calibration");
        let evidence = self.evidence;
        let decisions = CalibrationDecisions::at_signed_horizon(transcript, original);
        let mut pending = false;
        let mut uses = None;
        for (id, notice @ Notice(doc)) in self.calibration_notices() {
            if !notice.in_scope(&self.claim.scope)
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
                    trace.receipt.check("notice authority", Status::Fail,
                        "both policies excluded the calibration notice for lack of an admitted signature", &[id]);
                    continue;
                }
            }
            let uses = match &uses {
                Some(uses) => uses,
                None => uses.insert(self.delegated_calibration_uses(receipt, lineage)?),
            };
            let mut applicable_uses = Vec::new();
            for calibration in doc.roles("calibration") {
                for coordinates in uses.get(&calibration).into_iter().flatten() {
                    let applies = match notice.calibration_use(&self.claim.scope, *coordinates) {
                        WithdrawalApplicability::Applies => true,
                        WithdrawalApplicability::Excluded => false,
                        WithdrawalApplicability::Unknown(error) => return Err(error),
                    };
                    if current.is_some() {
                        trace.record_exclusion(id, calibration, !applies);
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
                let report = notice
                    .calibration_evidence(applicable_uses, |source| {
                        self.doc(source, Kind::Occurrence)
                    })?
                    .context(Problem::Invalid)?;
                trace.receipt.applicable_notices.insert(id);
                if let Some(sig) =
                    signatures.find(|sig| decisions.admitted.contains(&(id, *sig, report)))
                {
                    trace.receipt.pass("notice authority", "recipient verified the calibration authority and evidence cited by the signed assessment",
                        &[id, sig, report]);
                    continue;
                }
                trace.receipt.unknown(
                    "delegated calibration applicability",
                    "reassess with the calibration correction admitted by the recipient",
                    &[receipt, id, signature],
                );
            } else {
                trace.receipt.unknown(
                    "delegated calibration applicability",
                    "reassess because the signed judgement lacks a matching calibration decision under the recipient policy",
                    &[receipt, id],
                );
            }
            pending = true;
        }
        let inventory = evidence.inventory;
        // Only measurement arguments in the delegated lineage establish actual use.
        let arguments = lineage.iter().copied().filter(|id| {
            inventory
                .documents
                .get(id)
                .is_some_and(|doc| doc.kind == Kind::Argument)
        });
        for (id, Notice(notice)) in self.calibration_notices() {
            let previous = decisions.linked.get(&id);
            let mut uses = self.calibration_identities.affected_uses(
                &evidence,
                id,
                notice,
                arguments.clone(),
                evidence.horizon.member_count(),
                previous,
            )?;
            if !uses.unknown.is_empty() {
                trace.coverage.unresolved_notice.insert(id);
            }
            trace.coverage.include_premises(&uses.evidence);
            let mut frontier = BTreeSet::new();
            let witnesses = std::mem::take(&mut uses.witnesses);
            let uses = uses.collect_into(&mut frontier);
            let applies = !uses.is_empty();
            let mut same_authority = true;
            for (target, (signature, proof)) in witnesses {
                trace
                    .receipt
                    .calibration_identity(id, signature, &proof.inputs);
                trace.record_exclusion(id, target, !applies && frontier.is_empty());
                same_authority &= previous.is_some_and(|ids| ids.contains(&signature));
            }
            if applies {
                trace.receipt.applicable_notices.insert(id);
            }
            if !frontier.is_empty() || previous.is_some() != applies || (applies && !same_authority)
            {
                trace.receipt.frontier.extend(frontier);
                let mut inputs = vec![receipt, id];
                inputs.extend(uses);
                trace.receipt.unknown(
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
        lineage: &IdSet,
    ) -> Result<BTreeMap<Id, Vec<MeasurementUse<'a>>>> {
        let mut uses = BTreeMap::<_, Vec<_>>::new();
        crate::store::reachable([receipt], |id, pending| {
            if !id.is_record() || !lineage.contains(&id) {
                return Ok(());
            }
            let doc = self
                .documents()
                .get(&id)
                .context("calibration dependency is unavailable")?;
            match doc.kind {
                Kind::Calibration => {
                    uses.entry(id)
                        .or_default()
                        .push(MeasurementUse::coordinates(&self.claim));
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
                        .filter(|edge| doc.is_premise(&edge.role))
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
        trace: &mut Trace,
    ) -> Result<bool> {
        let out = &mut trace.receipt;
        out.pass(
            "notice authority",
            "verified Ed25519 signature and matching laboratory evidence",
            &[id, signature, report],
        );
        // A correction is discovered at the notice horizon, outside the original argument.
        // Its warrant includes the laboratory evidence and the attestation actually used.
        let premises = self
            .evidence
            .horizon
            .evidence_walk(&[id, signature], self.evidence.horizon.member_count());
        if trace.record_gaps(&premises).is_some() {
            trace.receipt.unknown(
                "calibration correction",
                "correction has missing or restricted inputs",
                &[id, report],
            );
            return Ok(false);
        }
        let scope = &self.documents()[&id].scope;
        Ok(!self.blocked(report, &premises, scope, measurement, impacts, trace)?)
    }

    fn applicable(
        &self,
        target: Id,
        measurement: MeasurementUse<'_>,
        scope: &str,
        trace: &mut Trace,
    ) -> Result<Vec<Id>> {
        let direct_keys = self.trusted("calibration");
        let mut branches = Vec::new();
        let mut correction_applies = false;
        for (id, notice @ Notice(n)) in self.calibration_notices() {
            let (source, identity, keys) = if n.links_to("calibration", target) {
                (target, None, direct_keys.as_ref().ok().copied())
            } else {
                let Some(source) = notice.calibration_source() else {
                    continue;
                };
                let identities = &self.calibration_identities;
                let Some(proof) = identities
                    .by_source
                    .get(&source)
                    .and_then(|by_scope| by_scope.get(scope))
                else {
                    continue;
                };
                if proof.recipient != target
                    || proof.source_scope != n.scope
                    || !measurement.matches_mode(&proof.mode)
                {
                    continue;
                }
                (source, Some(proof), identities.foreign_keys.get(&n.scope))
            };
            let role = notice.signature_role();
            let mut signatures = self.evidence.signatures(id, &n.scope, role, keys);
            let first = signatures.next();
            if first.is_none() && (identity.is_some() || notice.in_scope(scope)) {
                let reason = match (identity, &direct_keys) {
                    (Some(_), _) => "no admitted source calibration signature".into(),
                    (_, Err(error)) => error.to_string(),
                    _ => "no admissible calibration signature".into(),
                };
                trace
                    .receipt
                    .check("notice authority", Status::Fail, &reason, &[id]);
                continue;
            }
            let applies = notice.calibration_use(
                if identity.is_some() { &n.scope } else { scope },
                measurement,
            );
            if !matches!(applies, WithdrawalApplicability::Applies) {
                let (reason, inputs): (_, &[Id]) = if let Some(proof) = identity {
                    trace.record(id, target, &applies);
                    trace.receipt.calibration_identity(
                        id,
                        first.context("no admissible calibration signature")?,
                        &proof.inputs,
                    );
                    (
                        "outside effective mode or event interval for the linked calibration",
                        &[id, target],
                    )
                } else {
                    if first.is_some() && matches!(applies, WithdrawalApplicability::Excluded) {
                        trace.record_exclusion(id, target, true);
                    }
                    ("outside effective scope, mode or event interval", &[id])
                };
                if let WithdrawalApplicability::Unknown(error) = applies {
                    return Err(error);
                }
                trace.receipt.check(
                    "notice applicability",
                    Status::NotApplicable,
                    reason,
                    inputs,
                );
                continue;
            }
            let first = first.context("no admissible calibration signature")?;
            let mut impacts = Vec::new();
            let mut intact = |sig, report, trace: &mut Trace| {
                self.correction_warrant_intact([id, sig, report], &mut impacts, measurement, trace)
            };
            // An identity binds the surviving signature even on a later
            // laboratory error. Keep failed candidates for diagnostics only.
            let mut alternatives = Vec::new();
            let mut signatures = signatures.peekable();
            let accepted = if role == "calibration"
                && signatures.peek().is_some()
                && let Ok(report) = n.one("evidence")
            {
                std::iter::once(first).chain(signatures).find_map(|sig| {
                    if sig != first {
                        alternatives.push(sig);
                    }
                    Trace::trial(|attempt| intact(sig, report, attempt)).map(|trial| (sig, trial))
                })
            } else {
                None
            };
            trace.record_exclusion(id, target, false);
            let signature = accepted.as_ref().map_or(first, |w| w.0);
            if let Some(proof) = identity {
                trace
                    .receipt
                    .calibration_identity(id, signature, &proof.inputs);
            }
            let Some(report) = notice.calibration_evidence([(source, measurement)], |id| {
                self.doc(id, Kind::Occurrence)
            })?
            else {
                trace.receipt.applicable_notices.insert(id);
                trace.receipt.pass(
                    "notice authority",
                    "verified source calibration withdrawal",
                    &[id, signature],
                );
                bail!("linked calibration withdrawn for this use");
            };
            trace.receipt.applicable_notices.insert(id);
            correction_applies = true;
            if let Some((_, trial)) = accepted {
                trace.include_notices(trial);
                branches.push(id);
            } else {
                // A sole signer needs no selection. When all fail, preserve
                // the complete diagnostics and coverage of every failed route.
                for sig in std::iter::once(first).chain(alternatives) {
                    if intact(sig, report, trace)? {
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
        argument: &Document,
        observations: Option<&crate::science::ObservationRoles>,
        trace: &mut Trace,
    ) -> Result<Vec<Id>> {
        let claim = &self.claim;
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
            ensure!(edge.qualifier.is_empty(), Problem::Invalid);
            if edge.role == "claim"
                || edge.role == crate::science::RULE_ROLE
                || edge.role == "calibration"
            {
                continue;
            }
            let doc = self
                .documents()
                .get(&edge.target)
                .context(Problem::Unavailable(edge.target))?;
            let signal = observations.is_some_and(|roles| roles.signal(&edge.role, doc));
            ensure!(
                doc.same_context(claim)
                    && (signal || coordinates.agrees_with(doc))
                    && doc.roles("calibration").all(|cal| cal == id),
                Problem::OutsideScope
            );
        }
        let cases = self.applicable(id, coordinates, &claim.scope, trace)?;
        ensure!(
            cases
                .iter()
                .all(|notice| self.documents()[notice].text_field("unit")
                    == original.text_field("unit")),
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
