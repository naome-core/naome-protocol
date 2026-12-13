use super::Method;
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

impl<'a> MeasurementUse<'a> {
    pub(crate) fn from_reading(reading: &'a Document) -> Self {
        let mode = reading.fields.get("mode").and_then(|v| v.as_str());
        Self {
            mode,
            event: reading.fields.get("event").and_then(|v| v.as_i64()),
        }
    }

    pub(super) fn from_claim(claim: &'a Document) -> Self {
        match claim
            .fields
            .get("predicate")
            .and_then(serde_json::Value::as_str)
        {
            Some(
                "above" | "within" | "score-above" | "score-within" | "raw-change-above"
                | "training-target",
            ) => Self::from_reading(claim),
            _ => Self::default(),
        }
    }

    pub(crate) fn calibration_use(
        document: &'a Document,
        calibration: Option<&'a Document>,
    ) -> Self {
        let mut coordinates = Self::from_reading(document);
        // The simultaneous-bounds warrant takes its mode from the certificate.
        if document.argument_method() == Some(Method::SimultaneousBounds) {
            coordinates.mode = calibration.and_then(|doc| doc.fields.get("mode")?.as_str());
        }
        coordinates
    }

    pub(crate) fn coordinate_input(argument: &Document) -> Option<Id> {
        match argument.argument_method()? {
            Method::RecordedDifference => argument.one("reading").ok(),
            Method::SimultaneousBounds => argument.roles("reading").next(),
            Method::CertifiedHull => argument.one("projection").ok(),
            Method::TypedOutcome => argument.one("outcome").ok(),
            Method::Delegated => argument.one("claim").ok(),
            _ => None,
        }
    }

    pub(crate) fn for_argument(
        argument: &Document,
        lookup: impl FnOnce(Id) -> Option<&'a Document>,
    ) -> Option<Self> {
        let input = Self::coordinate_input(argument).and_then(lookup)?;
        // Forwarding binds the same claim. A restriction on the original
        // reading alone does not establish the scope of a new use.
        match (argument.argument_method()?, input.kind) {
            (Method::Delegated, Kind::Claim) => Some(Self::from_claim(input)),
            (Method::CertifiedHull, Kind::Projection)
            | (
                Method::RecordedDifference | Method::SimultaneousBounds | Method::TypedOutcome,
                Kind::Occurrence,
            ) => Some(Self::from_reading(input)),
            _ => None,
        }
    }

    pub(super) fn measured(mode: &'a str, event: i64) -> Self {
        Self {
            mode: Some(mode),
            event: Some(event),
        }
    }

    pub(crate) fn matches_declared_coordinates(self, record: &Document) -> bool {
        record.fields.get("mode").is_none_or(|value| {
            value
                .as_str()
                .is_some_and(|mode| !mode.trim().is_empty() && self.mode == Some(mode))
        }) && record.fields.get("event").is_none_or(|value| {
            value
                .as_i64()
                .is_some_and(|event| self.event == Some(event))
        })
    }

    pub(crate) fn complete(self) -> bool {
        self.mode.is_some() && self.event.is_some()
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
        self.0.fields.get("action")?.as_str()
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
        require_micrometres(self.0)?;
        require_micrometres(report)?;
        ensure!(
            report.kind == Kind::Occurrence
                && report.scope == self.0.scope
                && report.field::<i64>("bias")? == self.0.field::<i64>("bias")?,
            "notice evidence disagrees"
        );
        let reported: BTreeSet<_> = report.roles("calibration").collect();
        let limits = self.calibration_limits()?;
        if report.fields.contains_key("mode") {
            ensure!(
                report.field::<String>("mode")? == limits.mode,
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
        if document
            .fields
            .get("action")
            .and_then(serde_json::Value::as_str)
            != Some("withdraw")
        {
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
                !self.notice.0.field::<String>("reason")?.trim().is_empty(),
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

pub(super) fn require_micrometres(doc: &Document) -> Result<()> {
    ensure!(
        doc.field::<String>("unit")? == "um",
        "declared unit disagrees with the micrometre grid"
    );
    Ok(())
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
    calibration_report_corrections: BTreeSet<Id>,
}

impl WithdrawalChecks {
    pub(super) fn merge(&mut self, other: Self) {
        self.unresolved_notices.extend(other.unresolved_notices);
        for (notice, premises) in other.withdrawals {
            let checked = self.withdrawals.entry(notice).or_default();
            for (target, excluded) in premises {
                checked
                    .entry(target)
                    .and_modify(|previous| *previous &= excluded)
                    .or_insert(excluded);
            }
        }
        self.calibration_report_corrections
            .extend(other.calibration_report_corrections);
    }

    pub(super) fn record_calibration(&mut self, notice: Id, calibration: Id, applies: bool) {
        let applicability = if applies {
            WithdrawalApplicability::Applies
        } else {
            WithdrawalApplicability::Excluded
        };
        self.record(notice, &[calibration], &applicability);
    }

    pub(super) fn record(
        &mut self,
        notice: Id,
        targets: &[Id],
        applicability: &WithdrawalApplicability,
    ) {
        if matches!(applicability, WithdrawalApplicability::Unknown(_)) {
            self.unresolved_notices.insert(notice);
        }
        let excluded = matches!(applicability, WithdrawalApplicability::Excluded);
        let premises = self.withdrawals.entry(notice).or_default();
        for &target in targets {
            premises
                .entry(target)
                .and_modify(|previous| *previous &= excluded)
                .or_insert(excluded);
        }
    }

    pub(super) fn excludes_notice(&self, notices: &BTreeSet<Id>) -> bool {
        let mut premises = notices
            .iter()
            .filter_map(|id| self.withdrawals.get(id))
            .flat_map(BTreeMap::values)
            .peekable();
        premises.peek().is_some() && premises.all(|&excluded| excluded)
    }

    pub(crate) fn excludes_target(&self, notice: Id, target: Id) -> bool {
        self.withdrawals
            .get(&notice)
            .and_then(|premises| premises.get(&target))
            .copied()
            .unwrap_or(false)
    }

    pub(super) fn record_calibration_report_correction(&mut self, notice: Id) {
        self.calibration_report_corrections.insert(notice);
    }

    pub(super) fn reaches_calibration_report(&self, notice: Id) -> bool {
        self.calibration_report_corrections.contains(&notice)
    }
}
