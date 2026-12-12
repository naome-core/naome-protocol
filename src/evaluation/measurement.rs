use super::{
    AssessmentCoverage, CALIBRATION_IDENTITY_CHECK, EvaluationContext, MeasurementInterval,
    Receipt, Standing, Status,
    correction::{
        LinkedCalibrationNotice, MeasurementUse, Notice, WithdrawalApplicability, WithdrawalChecks,
        require_micrometres,
    },
    dependency_correction::DependencyCorrection,
};
use crate::store::{Closure, Snapshot};
use crate::{
    profile::{DependencyRole, Document, Kind, PublicKey},
    wire::Id,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct MeasurementCoordinates<'a> {
    pub(crate) mode: &'a str,
    pub(crate) event: i64,
}

impl<'a> MeasurementCoordinates<'a> {
    pub(crate) fn parse(mode: Option<&'a Value>, event: Option<&Value>) -> Result<Self> {
        Ok(Self {
            mode: mode
                .and_then(Value::as_str)
                .context("missing or invalid measurement mode")?,
            event: event
                .and_then(Value::as_i64)
                .context("missing or invalid measurement event")?,
        })
    }

    pub(super) fn agrees_with(self, document: &Document) -> bool {
        document
            .fields
            .get("mode")
            .is_none_or(|v| v.as_str() == Some(self.mode))
            && document
                .fields
                .get("event")
                .is_none_or(|v| v.as_i64() == Some(self.event))
    }
}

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
        let keys: BTreeMap<String, BTreeSet<PublicKey>> = self.policy.field("keys")?;
        let empty = BTreeSet::new();
        let trusted = keys.get("calibration").unwrap_or(&empty);
        let evidence = self.evidence_view();
        let decisions = CalibrationDecisions::at_signed_horizon(transcript, original);
        let mut pending = false;
        let mut uses = None;
        for &id in &self.inventory.notices {
            let doc = &self.inventory.documents[&id];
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
                Kind::Argument
                    if doc.fields.get("method").and_then(|v| v.as_str())
                        == Some("simultaneous-bounds") =>
                {
                    let cal_id = doc.one("calibration")?;
                    let calibration = self.doc(cal_id, Kind::Calibration)?;
                    let MeasurementCoordinates { mode, event } = MeasurementCoordinates::parse(
                        calibration.fields.get("mode"),
                        doc.fields.get("event"),
                    )?;
                    uses.entry(cal_id)
                        .or_default()
                        .push(MeasurementUse::measured(mode, event));
                }
                // A recorded difference uses the positions on the gauge record directly.
                Kind::Argument
                    if doc.fields.get("method").and_then(|v| v.as_str())
                        == Some("recorded-difference") => {}
                Kind::Notice | Kind::Policy | Kind::Attestation => {}
                _ => pending.extend(
                    doc.inputs
                        .iter()
                        .filter(|edge| {
                            matches!(
                                doc.dependency_role(edge),
                                DependencyRole::Evidence | DependencyRole::Outcome
                            )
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
        measurement: MeasurementUse<'_>,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
        coverage: &mut AssessmentCoverage,
    ) -> Result<bool> {
        // A correction is discovered at the notice horizon, outside the original argument.
        // Its warrant includes the laboratory evidence and the attestation actually used.
        let walk = self
            .horizon
            .evidence_walk(&[id, signature], None, self.horizon.member_count());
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
        let evidence_view = self.evidence_view();
        let mut report_blocked = false;
        for entry in &self.input_corrections {
            let impact = entry
                .correction
                .exposure(&evidence_view, &[report], premises)?;
            if entry.blocks_use(impact, report, premises, out) {
                withdrawals.record_calibration_report_correction(entry.id);
                report_blocked = true;
            }
        }
        let report_challenged = self.challenged(
            &self.inventory.documents[&id].scope,
            &premises.visited,
            measurement,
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
        MeasurementCoordinates { mode, event }: MeasurementCoordinates<'_>,
        scope: &str,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
        coverage: &mut AssessmentCoverage,
    ) -> Result<Vec<(Id, i64)>> {
        let measurement = MeasurementUse::measured(mode, event);
        let evidence = self.evidence_view();
        let keys = self
            .policy
            .field::<BTreeMap<String, BTreeSet<PublicKey>>>("keys");
        let mut branches = BTreeMap::new();
        let mut correction_applies = false;
        for &id in &self.inventory.notices {
            let n = &self.inventory.documents[&id];
            out.visible_notices.insert(id);
            if DependencyCorrection::is_correction(n) {
                continue;
            }
            let direct = n.roles("calibration").any(|candidate| target == candidate);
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
                    self.calibration_witnesses(id, n, first, signatures, measurement),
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
                            && proof.mode == mode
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
                        self.calibration_witnesses(id, n, first, signatures, measurement)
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
                    measurement,
                    out,
                    withdrawals,
                    coverage,
                )? {
                    branches.insert(id, n.field("bias")?);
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
    pub(super) fn measurement(
        &self,
        c: &Document,
        a: &Document,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
        coverage: &mut AssessmentCoverage,
    ) -> Result<Vec<Standing>> {
        let plan = self.doc(a.one("plan")?, Kind::Plan)?;
        require_micrometres(plan)?;
        let witness = self.doc(a.one("release")?, Kind::Occurrence)?;
        ensure!(
            plan.subject == c.subject
                && plan.scope == c.scope
                && witness.subject == c.subject
                && witness.scope == c.scope
                && witness.one("plan")? == a.one("plan")?
                && witness.field::<u64>("sealed")? < witness.field::<u64>("released")?
                && witness.field::<bool>("concealed")?,
            "plan or controlled release mismatch"
        );
        ensure!(
            self.policy.field::<String>("acquisition_basis")? == "admitted-custody",
            "no acquisition trust basis"
        );
        let permitted = [
            "plan",
            "release",
            "calibration",
            "guarantee",
            "claim",
            "reading",
            "stability",
        ];
        ensure!(
            a.inputs
                .iter()
                .all(|l| permitted.contains(&l.role.as_str()) && l.qualifier.is_empty()),
            "unknown required measurement role or qualifier"
        );
        let pred: String = c.field("predicate")?;
        let spec = Predicate::from_claim(c)?;
        ensure!(
            matches_registered_rules(c, plan),
            "claim and registered rule differ"
        );
        let cal_id = a.one("calibration")?;
        let cal = self.doc(cal_id, Kind::Calibration)?;
        require_micrometres(cal)?;
        let coordinates =
            MeasurementCoordinates::parse(cal.fields.get("mode"), a.fields.get("event"))?;
        ensure!(
            coordinates.agrees_with(witness),
            "controlled release outside the measured event or mode"
        );
        let MeasurementCoordinates { mode, event } = coordinates;
        let [from, to]: [i64; 2] = cal.field("interval")?;
        ensure!(
            cal.scope == c.scope && from <= event && event <= to,
            "calibration out of scope"
        );
        let g = self.doc(a.one("guarantee")?, Kind::Guarantee)?;
        ensure!(
            g.subject == c.subject
                && g.scope == c.scope
                && g.field::<String>("type")? == "simultaneous-absolute"
                && g.one("calibration")? == cal_id,
            "missing joint-bound warrant"
        );
        ensure!(
            coordinates.agrees_with(g),
            "error guarantee outside the measured event or mode"
        );
        let radius: i64 = g.field("radius")?;
        ensure!(radius >= 0, "negative error bound");
        let radius_um = match g.field::<String>("unit")?.as_str() {
            "um" => i128::from(radius),
            "mm" => i128::from(radius) * 1000,
            unit => bail!("unsupported guarantee unit: {unit}"),
        };
        let mut changes = Vec::new();
        let mut gauges = BTreeSet::new();
        for id in a.roles("reading") {
            let r = self.doc(id, Kind::Occurrence)?;
            let gauge: String = r.field("gauge")?;
            ensure!(
                r.subject == c.subject
                    && r.scope == c.scope
                    && r.one("calibration")? == cal_id
                    && r.field::<String>("mode")? == mode
                    && r.field::<i64>("event")? == event
                    && r.field::<String>("unit")? == "um"
                    && !gauge.trim().is_empty()
                    && gauges.insert(gauge),
                "incompatible or duplicated gauge"
            );
            let [before, after]: [i64; 2] = r.field("positions")?;
            changes.push(i128::from(after) - i128::from(before));
        }
        ensure!(changes.len() >= 2, "missing gauge");
        let stability = self.doc(a.one("stability")?, Kind::Occurrence)?;
        ensure!(
            stability.subject == c.subject
                && stability.scope == c.scope
                && stability.field::<bool>("stable")?,
            "missing stability evidence"
        );
        out.check(
            "acquisition policy",
            Status::Pass,
            "accepted local custody provenance under the pinned policy",
            &[a.one("release")?],
        );
        out.check("scope and exposure",Status::Pass,"same displacement, shared calibration, simultaneous absolute guarantees and controlled release",&[cal_id,a.one("plan")?,a.one("release")?,a.one("guarantee")?,a.one("stability")?]);
        let corrected =
            self.applicable(cal_id, coordinates, &c.scope, out, withdrawals, coverage)?;
        let mut biases: Vec<_> = corrected.into_iter().map(|(id, b)| (Some(id), b)).collect();
        if biases.is_empty() {
            biases.push((None, cal.field("bias")?))
        }
        let mut results = vec![];
        for (notice, bias) in biases {
            let mut intervals = vec![];
            for &d in &changes {
                let corrected = d - i128::from(bias);
                intervals.push([corrected - radius_um, corrected + radius_um]);
            }
            let mut hull = intervals[0];
            let mut joint = hull;
            for &[l, h] in &intervals[1..] {
                hull = [hull[0].min(l), hull[1].max(h)];
                joint = [joint[0].max(l), joint[1].min(h)];
            }
            let score = spec.score(hull);
            let standing = spec.claim(joint);
            out.branches.push(super::ReceiptBranch::Measurement {
                notice,
                bias,
                mode: mode.to_owned(),
                event,
                intervals: intervals.into_iter().map(MeasurementInterval).collect(),
                hull: MeasurementInterval(hull),
                joint: MeasurementInterval(joint),
                score,
                physical: standing,
            });
            out.check(
                "arithmetic replay",
                Status::Pass,
                "integer micrometres; subtract differential bias once",
                &a.roles("reading").collect::<Vec<_>>(),
            );
            if super::check_only(&pred) {
                out.check(&pred, score, "frozen hull rule", &[a.one("plan")?]);
            } else {
                if joint[0] > joint[1] {
                    out.unknown(
                        "joint consistency",
                        "incompatible guaranteed intervals",
                        &[a.one("guarantee")?],
                    );
                }
                results.push(standing)
            }
        }
        Ok(results)
    }
}

/// A claim can omit unused scores. Every rule it names can be disclosed by project_hull.
pub(super) fn matches_registered_rules(claim: &Document, source: &Document) -> bool {
    ["threshold", "band"].iter().all(|field| {
        claim
            .fields
            .get(*field)
            .is_none_or(|value| source.fields.get(*field) == Some(value))
    })
}

pub(super) enum Predicate {
    Above(i64),
    Within([i64; 2]),
}
impl Predicate {
    pub(super) fn display_claim(claim: &Document) -> Option<String> {
        let predicate = claim.fields.get("predicate")?.as_str()?;
        if claim.kind != Kind::Claim
            || !matches!(
                predicate,
                "above" | "within" | "score-above" | "score-within"
            )
        {
            return None;
        }
        let Ok(rule) = Self::from_claim(claim) else {
            return Some("Unrecognized measurement proposition".into());
        };
        let quantity = if super::check_only(predicate) {
            "The scoring hull"
        } else {
            "The displacement"
        };
        let relation = match (super::check_only(predicate), rule) {
            (true, Self::Above(t)) => format!("lies entirely above {t} µm"),
            (false, Self::Above(t)) => format!("exceeds {t} µm"),
            (_, Self::Within([a, b])) => format!("lies within [{a}, {b}] µm, inclusive"),
        };
        let mut text = format!("{quantity} {relation}");
        if let Some(mode) = claim.fields.get("mode").and_then(Value::as_str) {
            text.push_str(&format!(" in {mode} mode"));
        }
        if let Some(event) = claim.fields.get("event").and_then(Value::as_i64) {
            text.push_str(&format!(" at event {event}"));
        }
        text.push('.');
        Some(text)
    }

    pub(super) fn from_claim(c: &Document) -> Result<Self> {
        require_micrometres(c)?;
        Ok(match c.field::<String>("predicate")?.as_str() {
            "above" | "score-above" => Self::Above(c.field("threshold")?),
            "within" | "score-within" => {
                let [a, b] = c.field("band")?;
                ensure!(a <= b, "reversed forecast band");
                Self::Within([a, b])
            }
            _ => bail!("unknown measurement predicate"),
        })
    }
    pub(super) fn score(&self, [l, h]: [i128; 2]) -> Status {
        let pass = match self {
            Self::Above(t) => l > i128::from(*t),
            Self::Within([a, b]) => l >= i128::from(*a) && h <= i128::from(*b),
        };
        if pass { Status::Pass } else { Status::Fail }
    }
    fn claim(&self, interval: [i128; 2]) -> Standing {
        let [l, h] = interval;
        if l > h {
            return Standing::Unresolved;
        }
        if self.score(interval) == Status::Pass {
            return Standing::Supported;
        }
        match self {
            Self::Above(t) if h <= i128::from(*t) => Standing::Refuted,
            Self::Within([a, b]) if h < i128::from(*a) || l > i128::from(*b) => Standing::Refuted,
            _ => Standing::Unresolved,
        }
    }
}
