use super::Method;
use crate::prelude::*;
use crate::science::{self, BoundRule};
use anyhow::anyhow;
use std::{borrow::Borrow, rc::Rc};

impl Document {
    pub(crate) fn calibrated(&self) -> bool {
        self.argument_method() == Some(Method::DefinedRule) && self.has_role("calibration")
    }
}

/// A selection is local to an argument and the matching pins on its claim.
/// A native receipt lists dependencies again for audit and access. A copy
/// of a reachable edge there must not change how a rule used that input.
#[derive(Default)]
pub(super) struct RecordedUses {
    roles: BTreeMap<Id, BTreeSet<String>>,
    repeated: BTreeMap<Id, IdSet>,
}

impl RecordedUses {
    pub(super) fn include(&mut self, id: Id, argument: &Document, rule: &BoundRule<'_>) {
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

    pub(super) fn fields(&self, id: Id, edge: &Link) -> bool {
        self.roles
            .get(&id)
            .is_some_and(|roles| roles.contains(&edge.role))
    }

    pub(super) fn repeated(&self, id: Id, edge: &Link) -> bool {
        edge.role == "dependency"
            && self
                .repeated
                .get(&id)
                .is_some_and(|ids| ids.contains(&edge.target))
    }

    /// Resolve forwarded or indexed arguments against the recipient's own
    /// grants. Without a checked binding, retain all paths conservatively.
    pub(super) fn resolve(
        docs: &Documents,
        members: impl Iterator<Item = Id> + Clone,
        grants: Rc<science::Grants>,
        mut budget: usize,
    ) -> Self {
        let lookup = |id| docs.get(&id);
        let mut selected = Self::default();
        let documents = members.filter_map(|id| Some((id, lookup(id)?)));
        for (id, arg) in documents.clone() {
            if arg.argument_method() != Some(Method::DefinedRule) {
                continue;
            }
            let definition = arg.one(science::RULE_ROLE).ok().and_then(lookup);
            if definition.is_none_or(|d| {
                d.fields
                    .get("definition")
                    .and_then(|v| v.get("recorded"))
                    .is_none()
            }) {
                continue;
            }
            let Some(claim) = arg.one("claim").ok().and_then(lookup) else {
                continue;
            };
            if claim.kind == Kind::Claim
                && claim.same_context(arg)
                && let Ok(rule) = science::bind_rule(
                    science::Engine::new(docs, grants.clone(), claim, budget),
                    arg,
                    id,
                )
            {
                budget -= rule.binding_cost();
                selected.include(id, arg, &rule);
            }
        }
        if selected.is_empty() {
            return selected;
        }
        for (id, doc) in documents {
            if !doc.has_transcript() {
                continue;
            }
            let inputs = active_inputs(doc.roles("argument").collect(), lookup);
            if inputs.iter().any(|id| selected.roles.contains_key(id)) {
                let copies = doc
                    .roles("dependency")
                    .filter(|target| inputs.contains(target));
                selected.repeated.insert(id, copies.collect());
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
) -> IdSet {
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

    /// One walk over the signed argument graph. An incomplete path has no
    /// common coordinates, but all surviving siblings remain visible to
    /// report selection and to pre-release concealment checks.
    pub(crate) fn arguments<D: Borrow<Document>>(
        owner: D,
        lookup: impl Fn(Id) -> Option<D>,
    ) -> impl Iterator<Item = Option<D>> {
        let claim = owner.borrow().one("claim").ok();
        let mut first = Some(owner);
        let mut pending = Vec::new();
        let mut seen = BTreeSet::new();
        std::iter::from_fn(move || {
            loop {
                let item = if let Some(root) = first.take() {
                    root
                } else {
                    let (Some(id), kind) = pending.pop()? else {
                        return Some(None);
                    };
                    if !seen.insert((id, kind == Kind::Argument)) {
                        continue;
                    }
                    let Some(item) = lookup(id).filter(|v| v.borrow().kind == kind) else {
                        return Some(None);
                    };
                    item
                };
                let doc = item.borrow();
                if claim.is_none() || doc.one("claim").ok() != claim {
                    return Some(None);
                }
                if doc.kind == Kind::Assessment {
                    if !doc.has_role("argument") {
                        return Some(None);
                    }
                    pending.extend(doc.roles("argument").map(|id| (Some(id), Kind::Argument)));
                    continue;
                }
                if doc.argument_method() == Some(Method::Delegated) {
                    pending.push((doc.one("receipt").ok(), Kind::Assessment));
                }
                return Some(Some(item));
            }
        })
    }

    /// A delegate may use a coordinate only if the claim states it and the
    /// observations behind every forwarded argument agree.
    pub(crate) fn coordinate_inputs<D: Borrow<Document> + Clone>(
        argument: D,
        lookup: impl Fn(Id) -> Option<D>,
    ) -> Vec<(Id, CoordinateInput)> {
        use CoordinateInput::*;
        let owner = argument.borrow();
        let select = || {
            let claim = owner.one("claim").ok()?;
            let delegated = owner.argument_method() == Some(Method::Delegated);
            let mut inputs = Vec::new();
            if delegated {
                let declared = lookup(claim)?;
                (MeasurementUse::coordinates(declared.borrow()) != MeasurementUse::default())
                    .then_some(())?;
                inputs.push((claim, Claim));
            }
            for item in Self::arguments(argument.clone(), &lookup) {
                let item = item?;
                let arg = item.borrow();
                arg.same_context(owner).then_some(())?;
                match arg.argument_method()? {
                    Method::Delegated => {}
                    Method::DefinedRule => {
                        let statement = lookup(claim)?;
                        let statement = statement.borrow();
                        if delegated && !arg.calibrated() && !statement.measures() {
                            return None;
                        }
                        let readings = if statement.report_rule() {
                            arg.roles("outcome").map(|id| (id, Reading)).collect()
                        } else {
                            lookup(arg.one(science::RULE_ROLE).ok()?)?
                                .borrow()
                                .observation_roles()?
                                .inputs(arg)
                        };
                        if readings.is_empty() {
                            return None;
                        }
                        // A calibrated warrant already checked its own certificate.
                        inputs.extend(
                            readings
                                .into_iter()
                                .filter(|&(_, kind)| !delegated || kind != Calibration),
                        );
                    }
                    Method::CertifiedHull => inputs.push((arg.one("projection").ok()?, Projection)),
                    _ => return None,
                }
            }
            Some(inputs)
        };
        select().unwrap_or_default()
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

    /// An argument supplies the coordinates of its checked inputs. A reading
    /// can supply its own, while an unrelated record provides no exclusion.
    pub(crate) fn for_document(
        doc: &'a Document,
        lookup: impl Fn(Id) -> Option<&'a Document>,
    ) -> Self {
        if doc.kind == Kind::Argument {
            Self::for_argument(doc, lookup).unwrap_or_default()
        } else {
            Self::from_reading(doc)
        }
    }

    pub(super) fn for_argument(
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
        for arg in Self::arguments(owner, &lookup).flatten() {
            if arg.argument_method() == Some(Method::DefinedRule) {
                outcomes.extend(arg.roles("outcome"));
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
                .text_field("mode")
                .is_none_or(|m| !m.trim().is_empty())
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
