use super::Method;

impl Document {
    pub(crate) fn calibrated(&self) -> bool {
        matches!(self.argument_method(), Some(Method::DefinedRule)) && self.has_role("calibration")
    }
}
use crate::{
    profile::{Document, Kind},
    wire::Id,
};
use anyhow::{Context, Result, anyhow, ensure};
use std::collections::{BTreeMap, BTreeSet};

/// A selection is local to an argument and the matching pins on its claim.
/// A native receipt lists dependencies again for audit and access. A copy
/// of a reachable edge there must not change how a rule used that input.
#[derive(Default)]
pub(super) struct RecordedUses {
    roles: BTreeMap<Id, BTreeSet<String>>,
    repeated: BTreeMap<Id, BTreeSet<Id>>,
}

impl RecordedUses {
    pub(super) fn include(
        &mut self,
        id: Id,
        argument: &Document,
        rule: &crate::science::BoundRule<'_>,
    ) {
        if let Some(roles) = rule.observations().map(|r| &r.recorded)
            && !roles.is_empty()
            && let Ok(claim) = argument.one("claim")
        {
            self.roles.insert(id, roles.clone());
            self.roles
                .entry(claim)
                .or_default()
                .extend(roles.iter().cloned());
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.roles.is_empty()
    }

    pub(super) fn fields(&self, id: Id, edge: &crate::profile::Link) -> bool {
        self.roles
            .get(&id)
            .is_some_and(|roles| roles.contains(&edge.role))
    }

    pub(super) fn repeated(&self, id: Id, edge: &crate::profile::Link) -> bool {
        edge.role == "dependency"
            && self
                .repeated
                .get(&id)
                .is_some_and(|ids| ids.contains(&edge.target))
    }

    /// Resolve forwarded or indexed arguments against the recipient's own
    /// grants. Without a checked binding, retain all paths conservatively.
    pub(super) fn resolve(
        docs: &BTreeMap<Id, Document>,
        members: impl Iterator<Item = Id> + Clone,
        grants: std::rc::Rc<crate::science::Grants>,
        mut budget: usize,
    ) -> Self {
        let lookup = |id| docs.get(&id);
        let mut selected = Self::default();
        for id in members.clone() {
            let Some(argument) = lookup(id) else { continue };
            if argument.argument_method() != Some(Method::DefinedRule)
                || argument
                    .one(crate::science::RULE_ROLE)
                    .ok()
                    .and_then(lookup)
                    .and_then(|doc| doc.fields.get("definition")?.get("recorded"))
                    .is_none()
            {
                continue;
            }
            let Some(claim) = argument.one("claim").ok().and_then(lookup) else {
                continue;
            };
            if claim.kind != Kind::Claim || !claim.same_context(argument) {
                continue;
            }
            let engine = crate::science::Engine::new(docs, grants.clone(), claim, budget);
            let Ok(rule) = crate::science::bind_rule(engine, argument, id) else {
                continue;
            };
            budget -= rule.binding_cost();
            selected.include(id, argument, &rule);
        }
        if !selected.is_empty() {
            for id in members {
                let Some(doc) = lookup(id) else { continue };
                if doc.kind == Kind::Assessment && doc.fields.contains_key("original_transcript") {
                    let inputs = active_inputs(doc.roles("argument").collect(), lookup);
                    if inputs.iter().any(|id| selected.roles.contains_key(id)) {
                        selected.repeated.insert(
                            id,
                            doc.roles("dependency")
                                .filter(|target| inputs.contains(target))
                                .collect(),
                        );
                    }
                }
            }
        }
        selected
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct MeasurementUse<'a> {
    mode: Option<&'a str>,
    event: Option<i64>,
}

/// Keep the selecting method with each observation across delegation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoordinateInput {
    Claim,
    Calibration,
    Projection,
    Reading,
    CalibratedReading,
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
        if reading.kind == Kind::Projection || reading.measures() {
            Self::coordinates(reading)
        } else {
            Self::default()
        }
    }

    /// Only a selected measurement method gives these fields a meaning.
    pub(super) fn coordinates(reading: &'a Document) -> Self {
        Self {
            mode: reading.text_field("mode"),
            event: reading.fields.get("event").and_then(|v| v.as_i64()),
        }
    }

    pub(crate) fn calibration_use(
        document: &'a Document,
        calibration: Option<&'a Document>,
    ) -> Self {
        let mut coordinates = Self::coordinates(document);
        // A calibrated use takes its mode from the certificate.
        if document.calibrated() {
            coordinates.mode = calibration.and_then(|doc| doc.text_field("mode"));
        }
        coordinates
    }

    pub(crate) fn coordinate_inputs(
        argument: &Document,
        lookup: impl Fn(Id) -> Option<&'a Document>,
    ) -> Vec<(Id, CoordinateInput)> {
        Self::resolve_inputs(argument, |id| Ok(lookup(id))).unwrap_or_default()
    }

    /// A delegate may use a coordinate only if the claim states it and the
    /// observations behind every forwarded argument agree. Missing bindings
    /// cannot establish that a scoped withdrawal is irrelevant.
    pub(crate) fn resolve_inputs<D: std::borrow::Borrow<Document>>(
        argument: &Document,
        mut read: impl FnMut(Id) -> Result<Option<D>>,
    ) -> Result<Vec<(Id, CoordinateInput)>> {
        let Ok(claim) = argument.one("claim") else {
            return Ok(vec![]);
        };
        let mut pending = Vec::new();
        let mut seen = BTreeSet::new();
        let mut inputs = Vec::new();
        let delegated = argument.argument_method() == Some(Method::Delegated);
        if delegated {
            let Some(statement) = read(claim)? else {
                return Ok(vec![]);
            };
            if MeasurementUse::coordinates(statement.borrow()) == MeasurementUse::default() {
                return Ok(vec![]);
            }
            inputs.push((claim, CoordinateInput::Claim));
        }
        let mut arguments = BTreeSet::new();
        pending.push(None);
        while let Some(next) = pending.pop() {
            let stored;
            let arg = if let Some(id) = next {
                if !arguments.insert(id) {
                    continue;
                }
                let Some(doc) = read(id)? else {
                    return Ok(vec![]);
                };
                stored = doc;
                stored.borrow()
            } else {
                argument
            };
            if arg.one("claim").ok() != Some(claim) || !arg.same_context(argument) {
                return Ok(vec![]);
            }
            let selected = match arg.argument_method() {
                Some(Method::Delegated) => {
                    let Ok(id) = arg.one("receipt") else {
                        return Ok(vec![]);
                    };
                    if seen.insert(id) {
                        let Some(receipt) = read(id)? else {
                            return Ok(vec![]);
                        };
                        let doc = receipt.borrow();
                        if doc.kind != Kind::Assessment
                            || doc.one("claim").ok() != Some(claim)
                            || !doc.has_role("argument")
                        {
                            return Ok(vec![]);
                        }
                        pending.extend(doc.roles("argument").map(Some));
                    }
                    continue;
                }
                Some(Method::DefinedRule) => {
                    let Some(statement) = read(claim)? else {
                        return Ok(vec![]);
                    };
                    if delegated && !arg.calibrated() && !statement.borrow().measures() {
                        return Ok(vec![]);
                    }
                    if statement.borrow().report_rule() {
                        arg.roles("outcome")
                            .map(|id| (id, CoordinateInput::Reading))
                            .collect()
                    } else {
                        let Ok(id) = arg.one(crate::science::RULE_ROLE) else {
                            return Ok(vec![]);
                        };
                        read(id)?
                            .and_then(|rule| rule.borrow().observation_roles())
                            .map(|roles| roles.inputs(arg))
                            .unwrap_or_default()
                    }
                }
                Some(Method::CertifiedHull) => arg
                    .one("projection")
                    .into_iter()
                    .map(|id| (id, CoordinateInput::Projection))
                    .collect(),
                _ => return Ok(vec![]),
            };
            if selected.is_empty() {
                return Ok(vec![]);
            }
            // The calibrated warrant already checks all declared claim
            // coordinates against its certificate and argument event.
            inputs.extend(
                selected
                    .into_iter()
                    .filter(|&(_, kind)| !delegated || kind != CoordinateInput::Calibration),
            );
        }
        Ok(inputs)
    }

    pub(crate) fn measurements(
        argument: &'a Document,
        inputs: Vec<(Id, CoordinateInput)>,
        lookup: impl Fn(Id) -> Option<&'a Document>,
    ) -> impl Iterator<Item = Self> {
        use CoordinateInput::*;
        inputs.into_iter().map(move |(id, source)| {
            let Some(input) = lookup(id).filter(|input| {
                input.scope == argument.scope
                    && (source == Calibration || input.subject == argument.subject)
            }) else {
                return Self::default();
            };
            match (source, input.kind) {
                (Calibration, Kind::Calibration) => Self::calibration_use(argument, Some(input)),
                (Claim, Kind::Claim)
                | (Projection, Kind::Projection)
                | (CalibratedReading, Kind::Occurrence) => Self::coordinates(input),
                (Reading, Kind::Occurrence) => Self::from_reading(input),
                _ => Self::default(),
            }
        })
    }

    pub(crate) fn for_argument(
        argument: &'a Document,
        lookup: impl Fn(Id) -> Option<&'a Document>,
    ) -> Option<Self> {
        Self::for_inputs(argument, Self::coordinate_inputs(argument, &lookup), lookup)
    }

    pub(crate) fn for_inputs(
        argument: &'a Document,
        inputs: Vec<(Id, CoordinateInput)>,
        lookup: impl Fn(Id) -> Option<&'a Document>,
    ) -> Option<Self> {
        // Only a coordinate shared by every input can exclude a restriction
        // on the whole use. The other coordinate may still be unknown.
        Self::measurements(argument, inputs, lookup).reduce(|mut common, next| {
            if common.mode != next.mode {
                common.mode = None;
            }
            if common.event != next.event {
                common.event = None;
            }
            common
        })
    }

    /// Follow the signed arguments of this claim, independently of whether
    /// they establish a common coordinate for an entire delegated warrant.
    pub(crate) fn visit_arguments(
        owner: &'a Document,
        lookup: impl Fn(Id) -> Option<&'a Document>,
        mut visit: impl FnMut(&'a Document),
    ) {
        let Ok(claim) = owner.one("claim") else {
            return;
        };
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
                continue;
            }
            visit(arg);
            if arg.argument_method() == Some(Method::Delegated)
                && let Ok(id) = arg.one("receipt")
                && seen.insert(id)
                && let Some(receipt) = lookup(id)
                && receipt.kind == Kind::Assessment
            {
                pending.push(receipt);
            }
        }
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
        Self::visit_arguments(owner, &lookup, |arg| {
            if arg.argument_method() == Some(Method::DefinedRule) {
                outcomes.extend(arg.roles("outcome"));
            }
        });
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
    Unknown(BTreeSet<Id>),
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

/// A source notice whose target may be carried over a physical identity link.
pub(crate) struct LinkedCalibrationNotice<'a> {
    notice: Notice<'a>,
    pub source: Id,
    pub withdrawal: bool,
}

impl<'a> LinkedCalibrationNotice<'a> {
    pub(crate) fn parse(document: &'a Document) -> Option<Self> {
        let notice = Notice(document);
        let (source, withdrawal) = match document.optional("calibration").ok()? {
            Some(id) => (id, false),
            None if notice.action() == Some("withdraw") => (document.one("target").ok()?, true),
            None => return None,
        };
        Some(Self {
            notice,
            source,
            withdrawal,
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
            match self.notice.calibration_applies(scope, measurement) {
                Ok(false) => Excluded,
                Ok(true) => Applies,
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
