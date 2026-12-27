use super::Method;

impl Document {
    pub(crate) fn calibrated(&self) -> bool {
        matches!(self.argument_method(), Some(Method::DefinedRule))
            && self.roles("calibration").next().is_some()
    }

    pub(crate) fn recorded_only(&self) -> bool {
        self.argument_method() == Some(Method::DefinedRule)
            && !self.calibrated()
            && self.one("reading").is_ok()
    }
}
use crate::{
    profile::{Document, Kind},
    wire::Id,
};
use anyhow::{Context, Result, anyhow, ensure};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct MeasurementUse<'a> {
    mode: Option<&'a str>,
    event: Option<i64>,
}

pub(crate) struct ReportUse<'a> {
    pub(super) coordinates: MeasurementUse<'a>,
    pub(super) also_source: bool,
}

/// Search only the active links of an already bounded, in-memory inventory.
pub(super) fn active_inputs<'a>(
    mut pending: Vec<Id>,
    lookup: impl Fn(Id) -> Option<&'a Document>,
) -> BTreeSet<Id> {
    let mut visited = BTreeSet::new();
    while let Some(input) = pending.pop() {
        if visited.insert(input)
            && let Some(doc) = lookup(input)
        {
            pending.extend(doc.active_links().map(|edge| edge.target));
        }
    }
    visited
}

impl<'a> MeasurementUse<'a> {
    pub(crate) fn from_reading(reading: &'a Document) -> Self {
        let mode = reading.text_field("mode");
        Self {
            mode,
            event: reading.fields.get("event").and_then(|v| v.as_i64()),
        }
    }

    pub(super) fn from_claim(claim: &'a Document) -> Self {
        if claim.report_rule()
            || claim
                .roles(crate::science::EVIDENCE_RULE_ROLE)
                .next()
                .is_some()
            || claim.fields.contains_key("compare")
            || claim.builtin_predicate() == Some("raw-change-above")
        {
            Self::from_reading(claim)
        } else {
            Self::default()
        }
    }

    pub(crate) fn calibration_use(
        document: &'a Document,
        calibration: Option<&'a Document>,
    ) -> Self {
        let mut coordinates = Self::from_reading(document);
        // A calibrated use takes its mode from the certificate.
        if document.calibrated() {
            coordinates.mode = calibration.and_then(|doc| doc.text_field("mode"));
        }
        coordinates
    }

    pub(crate) fn coordinate_inputs(argument: &Document) -> impl Iterator<Item = (Id, Kind)> {
        let binding = match argument.argument_method() {
            Some(Method::DefinedRule) if argument.roles("reading").next().is_some() => {
                Some(("reading", Kind::Occurrence))
            }
            Some(Method::DefinedRule) if argument.calibrated() => {
                Some(("calibration", Kind::Calibration))
            }
            Some(Method::DefinedRule) => Some(("outcome", Kind::Occurrence)),
            Some(Method::CertifiedHull) => Some(("projection", Kind::Projection)),
            // Forwarding binds the same claim, not its original measurement.
            Some(Method::Delegated) => Some(("claim", Kind::Claim)),
            _ => None,
        };
        binding
            .filter(|&(role, kind)| kind == Kind::Occurrence || argument.one(role).is_ok())
            .into_iter()
            .flat_map(|(role, kind)| argument.roles(role).map(move |id| (id, kind)))
    }

    pub(crate) fn measurements(
        argument: &'a Document,
        lookup: impl Fn(Id) -> Option<&'a Document>,
    ) -> impl Iterator<Item = Self> {
        Self::coordinate_inputs(argument).map(move |(id, kind)| {
            let Some(input) = lookup(id).filter(|input| {
                input.kind == kind
                    && input.scope == argument.scope
                    && (kind == Kind::Calibration || input.subject == argument.subject)
            }) else {
                return Self::default();
            };
            match kind {
                Kind::Claim => Self::from_claim(input),
                Kind::Calibration => Self::calibration_use(argument, Some(input)),
                _ => Self::from_reading(input),
            }
        })
    }

    pub(crate) fn for_argument(
        argument: &'a Document,
        lookup: impl Fn(Id) -> Option<&'a Document>,
    ) -> Option<Self> {
        // Only a coordinate shared by every input can exclude a restriction
        // on the whole use. The other coordinate may still be unknown.
        Self::measurements(argument, lookup).reduce(|mut common, next| {
            if common.mode != next.mode {
                common.mode = None;
            }
            if common.event != next.event {
                common.event = None;
            }
            common
        })
    }

    /// A report can be an outcome of one argument and only a source of
    /// another. Follow the signed arguments of this use, never its siblings
    /// elsewhere in the archive or records reached only through provenance.
    pub(crate) fn reports(
        owner: &'a Document,
        lookup: impl Fn(Id) -> Option<&'a Document>,
    ) -> Option<impl Fn(Id) -> Option<ReportUse<'a>>> {
        let claim = owner.one("claim").ok()?;
        let statement = lookup(claim).filter(|c| c.report_rule())?;
        let mut outcomes = BTreeSet::new();
        let mut pending = vec![owner];
        let mut seen = BTreeSet::new();
        while let Some(arg) = pending.pop() {
            if arg.one("claim").ok() != Some(claim) {
                continue;
            }
            if arg.kind == Kind::Assessment {
                pending.extend(
                    arg.roles("argument")
                        .filter(|id| seen.insert(*id))
                        .filter_map(&lookup)
                        .filter(|doc| doc.kind == Kind::Argument),
                );
            } else if arg.argument_method() == Some(Method::DefinedRule) {
                outcomes.extend(arg.roles("outcome"));
            } else if arg.argument_method() == Some(Method::Delegated)
                && let Ok(id) = arg.one("receipt")
                && seen.insert(id)
                && let Some(receipt) = lookup(id)
                && receipt.kind == Kind::Assessment
            {
                pending.push(receipt);
            }
        }
        let sources = std::cell::OnceCell::new();
        Some(move |target| {
            let doc = lookup(target)?;
            let (id, report) =
                if doc.kind == Kind::Attestation && doc.text_field("role") == Some("outcome") {
                    let id = doc.one("signed-original").ok()?;
                    (id, lookup(id)?)
                } else {
                    (target, doc)
                };
            (outcomes.contains(&id)
                && report.kind == Kind::Occurrence
                && report.same_context(statement))
            .then(|| ReportUse {
                coordinates: Self::from_reading(report),
                also_source: sources
                    .get_or_init(|| {
                        let roots = outcomes
                            .iter()
                            .filter_map(|&id| lookup(id))
                            .chain([statement])
                            .flat_map(|doc| doc.roles("source-input"))
                            .collect();
                        active_inputs(roots, &lookup)
                    })
                    .contains(&target),
            })
        })
    }

    /// A signed outcome and a citation of the same original are independent
    /// uses. Neither one can exclude a withdrawal for the other.
    pub(crate) fn uses(self, report: Option<ReportUse<'a>>) -> impl Iterator<Item = Self> {
        let common = report.as_ref().is_none_or(|r| r.also_source);
        report
            .map(|r| r.coordinates)
            .into_iter()
            .chain(common.then_some(self))
    }

    /// Notices can exclude a use on either known coordinate. A measured
    /// result or a certified projection always requires both coordinates.
    pub(crate) fn required(self) -> Result<(&'a str, i64)> {
        Ok((
            self.mode.context("missing or invalid measurement mode")?,
            self.event.context("missing or invalid measurement event")?,
        ))
    }

    pub(super) fn agrees_with(self, record: &Document) -> bool {
        record
            .fields
            .get("mode")
            .is_none_or(|v| v.as_str().is_some_and(|m| self.matches_mode(m)))
            && record
                .fields
                .get("event")
                .is_none_or(|v| v.as_i64().is_some_and(|e| self.event == Some(e)))
    }

    pub(crate) fn matches_declared_coordinates(self, record: &Document) -> bool {
        self.agrees_with(record)
            && record
                .fields
                .get("mode")
                .is_none_or(|v| v.as_str().is_some_and(|m| !m.trim().is_empty()))
    }

    pub(crate) fn matches_mode(self, mode: &str) -> bool {
        self.mode == Some(mode)
    }

    fn outside_mode(self, required: &str) -> bool {
        self.mode.is_some_and(|mode| mode != required)
    }

    fn outside_interval(self, bounds: [i64; 2]) -> bool {
        self.event
            .is_some_and(|event| !(bounds[0]..=bounds[1]).contains(&event))
    }
}

pub(crate) enum WithdrawalApplicability {
    Applies,
    Excluded,
    Unknown(anyhow::Error),
}

/// A notice's target and scope rules, independent of recipient admission.
#[derive(Clone, Copy)]
pub(crate) struct Notice<'a>(pub(crate) &'a Document);

impl<'a> Notice<'a> {
    pub(crate) fn action(self) -> Option<&'a str> {
        self.0.text_field("action")
    }

    pub(crate) fn in_scope(self, scope: &str) -> bool {
        self.0.scope == scope
    }

    fn targets(self) -> impl Iterator<Item = Id> + 'a {
        self.0.roles("target")
    }

    pub(crate) fn target_endpoints(self) -> BTreeSet<Id> {
        self.targets().collect()
    }

    pub(crate) fn matching_targets(
        self,
        premises: &'a BTreeSet<Id>,
    ) -> impl Iterator<Item = Id> + 'a {
        self.targets().filter(move |&id| premises.contains(&id))
    }

    pub(crate) fn withdrawal(
        self,
        scope: &str,
        measurement: MeasurementUse<'_>,
    ) -> WithdrawalApplicability {
        if !self.in_scope(scope) {
            return WithdrawalApplicability::Excluded;
        }
        let mode = self
            .0
            .fields
            .get("mode")
            .map(|value| {
                value
                    .as_str()
                    .filter(|mode| !mode.is_empty())
                    .context("invalid withdrawal mode")
            })
            .transpose();
        let interval = self
            .0
            .fields
            .get("interval")
            .map(|_| {
                let [first, last] = self.0.field::<[i64; 2]>("interval")?;
                ensure!(first <= last, "reversed withdrawal interval");
                Ok([first, last])
            })
            .transpose();

        use WithdrawalApplicability::{Applies, Excluded, Unknown};
        match (mode, interval) {
            (Ok(Some(required)), _) if measurement.outside_mode(required) => Excluded,
            (_, Ok(Some(bounds))) if measurement.outside_interval(bounds) => Excluded,
            (Err(error), _) | (_, Err(error)) => Unknown(error),
            (Ok(Some(_)), _) if measurement.mode.is_none() => {
                Unknown(anyhow!("withdrawal needs a measurement mode"))
            }
            (_, Ok(Some(_))) if measurement.event.is_none() => {
                Unknown(anyhow!("withdrawal needs a measurement event"))
            }
            _ => Applies,
        }
    }

    pub(crate) fn excludes_current_withdrawal(
        self,
        scope: &str,
        measurement: MeasurementUse<'_>,
    ) -> bool {
        matches!(
            self.withdrawal(scope, measurement),
            WithdrawalApplicability::Excluded
        )
    }

    pub(crate) fn blocks_use(self, scope: &str, measurement: MeasurementUse<'_>) -> bool {
        self.in_scope(scope)
            && match self.action() {
                Some("withdraw") => !self.excludes_current_withdrawal(scope, measurement),
                Some("challenge" | "replace") => true,
                _ => false,
            }
    }

    pub(crate) fn calibration_applies(
        self,
        scope: &str,
        measurement: MeasurementUse<'_>,
    ) -> Result<bool> {
        if !self.in_scope(scope) {
            return Ok(false);
        }
        let applies = !self.calibration_limits()?.excludes_measurement(measurement);
        if applies {
            self.0.one("calibration")?;
        }
        Ok(applies)
    }

    pub(crate) fn calibration_evidence<'b, 'm>(
        self,
        uses: impl IntoIterator<Item = (Id, MeasurementUse<'m>)>,
        read: impl FnOnce(Id) -> Result<&'b Document>,
    ) -> Result<Id> {
        let id = self.0.one("evidence")?;
        let report = read(id)?;
        let unit = self.0.field::<&str>("unit")?;
        let mut fields = self
            .0
            .fields
            .iter()
            .filter(|(k, _)| {
                !matches!(
                    k.as_str(),
                    "interval" | "mode" | "reason" | "action" | "unit"
                )
            })
            .peekable();
        ensure!(
            report.kind == Kind::Occurrence
                && report.scope == self.0.scope
                && !unit.trim().is_empty()
                && report.text_field("unit") == Some(unit)
                && fields.peek().is_some()
                && fields.all(|(k, v)| report.fields.get(k) == Some(v)),
            "notice evidence disagrees"
        );
        let reported: BTreeSet<_> = report.roles("calibration").collect();
        let limits = self.calibration_limits()?;
        if report.fields.contains_key("mode") {
            ensure!(
                report.field::<&str>("mode")? == limits.mode,
                "laboratory report does not cover the correction mode"
            );
        }
        let window = report
            .fields
            .get("interval")
            .map(|_| report.field::<[i64; 2]>("interval"))
            .transpose()?;
        for (calibration, measurement) in uses {
            ensure!(
                reported.is_empty() || reported.contains(&calibration),
                "laboratory report names a different calibration"
            );
            if let Some([first, last]) = window {
                // Without a recorded event, the report must cover every possible use of this notice.
                let [start, end] = measurement
                    .event
                    .map_or(limits.interval, |event| [event, event]);
                ensure!(
                    first <= start && end <= last,
                    "laboratory report does not cover the measurement interval"
                );
            }
        }
        Ok(id)
    }

    pub(crate) fn calibration_limits(self) -> Result<CalibrationLimits<'a>> {
        let interval: [i64; 2] = self.0.field("interval")?;
        let mode: String = self.0.field("mode")?;
        ensure!(
            !mode.is_empty() && interval[0] <= interval[1],
            "invalid calibration correction scope"
        );
        Ok(CalibrationLimits {
            notice: self,
            mode,
            interval,
        })
    }
}

/// A genuine attestation is a candidate dependency even before a recipient chooses its trusted keys.
pub(crate) fn calibration_signer(
    signature: &Document,
    correction: Id,
    scope: &str,
) -> Option<crate::profile::PublicKey> {
    signer_for_role(signature, correction, scope, "calibration")
}

pub(crate) fn signer_for_role(
    signature: &Document,
    original: Id,
    scope: &str,
    role: &str,
) -> Option<crate::profile::PublicKey> {
    use crate::profile::{RESEARCH_POLICY, verify_attestation};
    let key = signature.subject.parse().ok()?;
    verify_attestation(
        signature,
        original,
        scope,
        role,
        RESEARCH_POLICY,
        &[key].into(),
    )
    .ok()?;
    Some(key)
}

/// A source notice whose target may be carried over a physical identity link.
pub(crate) struct LinkedCalibrationNotice<'a> {
    notice: Notice<'a>,
    pub source: Id,
    pub withdrawal: bool,
}

impl<'a> LinkedCalibrationNotice<'a> {
    pub(crate) fn parse(document: &'a Document) -> Option<Self> {
        let notice = Notice(document);
        if document.roles("calibration").next().is_some() {
            return Some(Self {
                notice,
                source: document.one("calibration").ok()?,
                withdrawal: false,
            });
        }
        if document.text_field("action") != Some("withdraw") {
            return None;
        }
        Some(Self {
            notice,
            source: document.one("target").ok()?,
            withdrawal: true,
        })
    }

    pub(crate) fn signature_role(&self) -> &'static str {
        if self.withdrawal {
            "notice"
        } else {
            "calibration"
        }
    }

    pub(crate) fn applicability(&self, measurement: MeasurementUse<'_>) -> WithdrawalApplicability {
        use WithdrawalApplicability::{Applies, Excluded, Unknown};
        let scope = &self.notice.0.scope;
        if self.withdrawal {
            self.notice.withdrawal(scope, measurement)
        } else {
            match self.notice.calibration_limits() {
                Ok(limits) if limits.excludes_measurement(measurement) => Excluded,
                Ok(_) => Applies,
                Err(error) => Unknown(error),
            }
        }
    }

    pub(crate) fn verify_evidence<'b, 'm>(
        &self,
        measurements: impl IntoIterator<Item = MeasurementUse<'m>>,
        read: impl FnOnce(Id) -> Result<&'b Document>,
    ) -> Result<Option<Id>> {
        if self.withdrawal {
            ensure!(
                !self.notice.0.field::<&str>("reason")?.trim().is_empty(),
                "missing notice reason"
            );
            Ok(None)
        } else {
            self.notice
                .calibration_evidence(measurements.into_iter().map(|m| (self.source, m)), read)
                .map(Some)
        }
    }
}

pub(crate) struct CalibrationLimits<'a> {
    notice: Notice<'a>,
    mode: String,
    interval: [i64; 2],
}

impl CalibrationLimits<'_> {
    pub(crate) fn excludes_measurement(&self, measurement: MeasurementUse<'_>) -> bool {
        measurement.outside_mode(&self.mode) || measurement.outside_interval(self.interval)
    }

    pub(crate) fn excludes(&self, document: &Document, calibration: Option<&Document>) -> bool {
        !self.notice.in_scope(&document.scope)
            || self.excludes_measurement(MeasurementUse::calibration_use(document, calibration))
            || document
                .fields
                .get("mode")
                .is_some_and(|value| !value.is_string())
    }
}

/// For each notice and premise, whether every checked use excluded the withdrawal.
/// An absent entry or any unknown applicability leaves the dependency open.
#[derive(Default)]
pub(crate) struct WithdrawalChecks {
    withdrawals: BTreeMap<Id, BTreeMap<Id, bool>>,
    // Keep diagnostics with the checked witnesses until the evaluator selects them.
    pub(super) unresolved_notices: BTreeSet<Id>,
    // A report or interpretation can depend on a source outside every argument.
    pub(super) other_corrections: BTreeSet<Id>,
}

impl WithdrawalChecks {
    pub(super) fn merge(&mut self, other: Self) {
        self.unresolved_notices.extend(other.unresolved_notices);
        for (notice, premises) in other.withdrawals {
            for (target, excluded) in premises {
                self.record_exclusion(notice, target, excluded);
            }
        }
        self.other_corrections.extend(other.other_corrections);
    }

    pub(super) fn record_exclusion(&mut self, notice: Id, target: Id, excluded: bool) {
        self.withdrawals
            .entry(notice)
            .or_default()
            .entry(target)
            .and_modify(|previous| *previous &= excluded)
            .or_insert(excluded);
    }

    pub(super) fn record(
        &mut self,
        notice: Id,
        target: Id,
        applicability: &WithdrawalApplicability,
    ) {
        if matches!(applicability, WithdrawalApplicability::Unknown(_)) {
            self.unresolved_notices.insert(notice);
        }
        self.record_exclusion(
            notice,
            target,
            matches!(applicability, WithdrawalApplicability::Excluded),
        );
    }

    pub(super) fn excludes_notice(&self, notice: Id) -> bool {
        self.withdrawals.get(&notice).is_some_and(|targets| {
            !targets.is_empty() && targets.values().all(|&excluded| excluded)
        })
    }

    pub(crate) fn excludes_target(&self, notice: Id, target: Id) -> bool {
        self.withdrawals
            .get(&notice)
            .and_then(|premises| premises.get(&target))
            .copied()
            .unwrap_or(false)
    }
}
