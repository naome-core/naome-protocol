use super::usage::MeasurementUse;
use crate::prelude::*;
use anyhow::anyhow;

pub(crate) enum WithdrawalApplicability {
    Applies,
    Excluded,
    Unknown(anyhow::Error),
}

#[derive(Clone, Copy)]
pub(crate) enum Challenge {
    Applies,
    Unknown(Id),
}

/// Check each witness once for this measured use. A definite blocker
/// supersedes any undecided paths. Keep only the latter's live causes.
pub(crate) enum Survival {
    Intact,
    Blocked,
    Unknown(IdSet),
}

pub(crate) fn survives<E>(
    witness: Id,
    mut challengers: impl FnMut(Id) -> Result<Vec<(Id, Challenge)>, E>,
) -> Result<Survival, E> {
    use Survival::*;
    let first = challengers(witness)?;
    if first.is_empty() {
        return Ok(Intact);
    }
    let mut decided = BTreeMap::new();
    let mut stack = vec![(witness, first, BTreeSet::new())];
    while let Some((id, signatures, pending)) = stack.last_mut() {
        let state = match signatures.last().copied() {
            Some((next, effect)) => {
                let Some(child) = decided.get(&next) else {
                    stack.push((next, challengers(next)?, BTreeSet::new()));
                    continue;
                };
                signatures.pop();
                match (child, effect) {
                    (Intact, Challenge::Applies) => Blocked,
                    (Blocked, _) => continue,
                    (Intact, Challenge::Unknown(notice)) => {
                        pending.insert(notice);
                        continue;
                    }
                    (Unknown(notices), _) => {
                        pending.extend(notices);
                        continue;
                    }
                }
            }
            None if pending.is_empty() => Intact,
            None => Unknown(std::mem::take(pending)),
        };
        decided.insert(*id, state);
        stack.pop();
    }
    Ok(decided.remove(&witness).unwrap())
}

/// A notice's target and scope rules, independent of recipient admission.
#[derive(Clone, Copy)]
pub(crate) struct Notice<'a>(pub(crate) &'a Document);

/// A calibration rule may read the same open-ended set of value fields
/// that a laboratory report must substantiate on a replacement notice.
pub(crate) fn calibration_operand(field: &str) -> bool {
    !matches!(field, "interval" | "mode" | "reason" | "action" | "unit")
}

impl<'a> Notice<'a> {
    /// Only these notice actions can challenge a premise or a signature.
    pub(crate) fn action(self) -> Option<&'a str> {
        self.0
            .text_field("action")
            .filter(|a| matches!(*a, "withdraw" | "replace" | "challenge"))
    }

    pub(crate) fn in_scope(self, scope: &str) -> bool {
        self.0.scope == scope
    }

    fn targets(self) -> impl Iterator<Item = Id> + 'a {
        self.0.roles("target")
    }

    pub(crate) fn target_endpoints(self) -> IdSet {
        self.targets().collect()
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
            .map(|v| {
                v.as_str()
                    .filter(|s| !s.is_empty())
                    .context("invalid withdrawal mode")
            })
            .transpose();
        let interval = self
            .0
            .optional_field::<[i64; 2]>("interval")
            .and_then(|bounds| {
                ensure!(
                    bounds.is_none_or(|[first, last]| first <= last),
                    "reversed withdrawal interval"
                );
                Ok(bounds)
            });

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

    pub(crate) fn signature_challenge(
        self,
        id: Id,
        measurement: MeasurementUse<'_>,
    ) -> Option<Challenge> {
        if !self.0.text_field("reason").is_some_and(|s| !s.is_empty()) {
            return None;
        }
        match self.action() {
            Some("withdraw") => match self.withdrawal(&self.0.scope, measurement) {
                WithdrawalApplicability::Applies => Some(Challenge::Applies),
                WithdrawalApplicability::Unknown(_) => Some(Challenge::Unknown(id)),
                WithdrawalApplicability::Excluded => None,
            },
            Some("challenge" | "replace") => Some(Challenge::Applies),
            _ => None,
        }
    }

    pub(crate) fn blocks_use(self, scope: &str, measurement: MeasurementUse<'_>) -> bool {
        self.in_scope(scope)
            && match self.action() {
                Some("withdraw") => !self.excludes_current_withdrawal(scope, measurement),
                Some("challenge" | "replace") => true,
                _ => false,
            }
    }

    /// Identity links transport a single calibration or its withdrawal.
    pub(super) fn calibration_source(self) -> Option<Id> {
        match self.0.optional("calibration").ok()? {
            None if self.action() == Some("withdraw") => self.0.one("target").ok(),
            calibration => calibration,
        }
    }

    pub(super) fn signature_role(self) -> &'static str {
        if self.0.has_role("calibration") {
            "calibration"
        } else {
            "notice"
        }
    }

    pub(super) fn calibration_use(
        self,
        scope: &str,
        measurement: MeasurementUse<'_>,
    ) -> WithdrawalApplicability {
        use WithdrawalApplicability::*;
        if !self.in_scope(scope) {
            return Excluded;
        }
        if self.signature_role() == "notice" {
            return self.withdrawal(scope, measurement);
        }
        match self.calibration_limits() {
            Ok(limits) if limits.excludes_measurement(measurement) => Excluded,
            Ok(_) => self.0.one("calibration").map_or_else(Unknown, |_| Applies),
            Err(error) => Unknown(error),
        }
    }

    pub(super) fn calibration_evidence<'b, 'm>(
        self,
        uses: impl IntoIterator<Item = (Id, MeasurementUse<'m>)>,
        read: impl FnOnce(Id) -> Result<&'b Document>,
    ) -> Result<Option<Id>> {
        if self.signature_role() == "notice" {
            ensure!(
                !self.0.field::<&str>("reason")?.trim().is_empty(),
                "missing notice reason"
            );
            return Ok(None);
        }
        let id = self.0.one("evidence")?;
        let report = read(id)?;
        let unit = self.0.field::<&str>("unit")?;
        let mut fields = self
            .0
            .fields
            .iter()
            .filter(|(key, _)| calibration_operand(key))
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
        ensure!(
            report
                .optional_field::<&str>("mode")?
                .is_none_or(|mode| mode == limits.mode),
            "laboratory report does not cover the correction mode"
        );
        let window: Option<[i64; 2]> = report.optional_field("interval")?;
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
        Ok(Some(id))
    }

    pub(crate) fn calibration_limits(self) -> Result<CalibrationLimits<'a>> {
        let interval: [i64; 2] = self.0.field("interval")?;
        let mode: &str = self.0.field("mode")?;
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

pub(crate) struct CalibrationLimits<'a> {
    notice: Notice<'a>,
    mode: &'a str,
    interval: [i64; 2],
}

impl CalibrationLimits<'_> {
    pub(crate) fn excludes_measurement(&self, measurement: MeasurementUse<'_>) -> bool {
        measurement.outside_mode(self.mode) || measurement.outside_interval(self.interval)
    }

    pub(crate) fn excludes(&self, document: &Document, calibration: Option<&Document>) -> bool {
        !self.notice.in_scope(&document.scope)
            || (document.calibrated() || document.kind == Kind::Occurrence)
                && document
                    .one("calibration")
                    .is_ok_and(|id| self.notice.0.links_to("calibration", id))
                && self.excludes_measurement(MeasurementUse::calibration_use(document, calibration))
    }
}

/// A separate active use takes precedence. A documentary challenge is
/// irrelevant to this use, but does not settle a required notice.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NoticeUse {
    Active,
    Documentary,
    Excluded,
}

/// Diagnostics and uses stay together until a witness has been selected.
/// The query's budget and record cache never belong to a provisional witness.
#[derive(Default)]
pub(crate) struct Trace {
    pub(crate) receipt: super::Receipt,
    pub(super) coverage: super::AssessmentCoverage,
    withdrawals: BTreeMap<Id, BTreeMap<Id, NoticeUse>>,
}

impl Trace {
    /// An alternative can fail or be indeterminate without contaminating
    /// the selected witness. Only the final decision owns diagnostics.
    pub(super) fn trial(check: impl FnOnce(&mut Self) -> Result<bool>) -> Option<Self> {
        let mut trial = Self::default();
        matches!(check(&mut trial), Ok(true)).then_some(trial)
    }

    /// A witness contributes notice checks, not its own argument tasks or standing.
    pub(super) fn include_notices(&mut self, other: Self) {
        self.receipt.checks.extend(other.receipt.checks);
        self.receipt.dependencies.extend(other.receipt.dependencies);
        self.receipt
            .applicable_notices
            .extend(other.receipt.applicable_notices);
        self.coverage
            .unresolved_notice
            .extend(other.coverage.unresolved_notice);
        for (notice, premises) in other.withdrawals {
            for (target, usage) in premises {
                self.include(notice, target, usage);
            }
        }
    }

    fn include(&mut self, notice: Id, target: Id, usage: NoticeUse) {
        self.withdrawals
            .entry(notice)
            .or_default()
            .entry(target)
            .and_modify(|previous| *previous = (*previous).min(usage))
            .or_insert(usage);
    }

    pub(super) fn documentary(&mut self, id: Id, notice: Notice<'_>, targets: Vec<Id>) {
        let usage = match notice.action() {
            Some("withdraw") => NoticeUse::Excluded,
            Some("challenge" | "replace") => NoticeUse::Documentary,
            _ => return,
        };
        for target in targets {
            self.include(id, target, usage);
        }
    }

    pub(super) fn record_exclusion(&mut self, notice: Id, target: Id, excluded: bool) {
        let usage = if excluded {
            NoticeUse::Excluded
        } else {
            NoticeUse::Active
        };
        self.include(notice, target, usage);
    }

    pub(super) fn record(
        &mut self,
        notice: Id,
        target: Id,
        applicability: &WithdrawalApplicability,
    ) {
        if matches!(applicability, WithdrawalApplicability::Unknown(_)) {
            self.coverage.unresolved_notice.insert(notice);
        }
        self.record_exclusion(
            notice,
            target,
            matches!(applicability, WithdrawalApplicability::Excluded),
        );
    }

    pub(super) fn excludes_notice(&self, notice: Id) -> bool {
        self.withdrawals.get(&notice).is_some_and(|targets| {
            !targets.is_empty() && targets.values().all(|&usage| usage == NoticeUse::Excluded)
        })
    }

    pub(crate) fn excludes_target(&self, notice: Id, target: Id) -> bool {
        self.withdrawals
            .get(&notice)
            .and_then(|premises| premises.get(&target))
            .is_some_and(|&usage| usage != NoticeUse::Active)
    }
}
