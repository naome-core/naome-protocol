//! Which evidence an argument uses, independently of any decision about that evidence.
use super::{EvaluationContext, Method};
use crate::prelude::*;
use crate::profile::audit_role;
use crate::science::{self, BoundRule};
use crate::store::{Archive, Closure};
use std::cell::OnceCell;
use std::{borrow::Borrow, rc::Rc};

// A projection and a reported outcome name the same role on the argument
// and its signature. An assessment is signed by an independently admitted assessor.
pub(super) const PROJECTION: &str = "projection";
pub(super) const OUTCOME: &str = "outcome";
pub(crate) const RECEIPT: &str = "receipt";
pub(super) const ASSESSOR: &str = "assessor";

impl Document {
    pub(crate) fn reading(&self) -> bool {
        matches!(self.kind, Kind::Occurrence | Kind::Projection)
    }

    /// Structural routing never grants authority. A policy can narrow the
    /// signer, and an unsigned checker input has no implicit signature edge.
    pub(super) fn uses_signature(
        &self,
        docs: &Documents,
        policy: Option<&Document>,
        signed: &BTreeMap<Id, BTreeSet<&str>>,
    ) -> Option<bool> {
        use science::{ADMISSION_ROLE, CHECKER_ADMISSION, CHECKER_ROLE};
        let uses = |id, role: Option<&str>| {
            signed
                .get(&id)
                .is_some_and(|roles| role.is_none_or(|r| roles.contains(r)))
        };
        let method = if self.kind == Kind::Derivation && self.has_role("interpretation") {
            Method::Delegated
        } else {
            self.argument_method()?
        };
        let (input, signer) = match method {
            Method::DefinedRule => (OUTCOME, Some(OUTCOME)),
            Method::CertifiedHull => (PROJECTION, Some(PROJECTION)),
            Method::Delegated => (RECEIPT, Some(ASSESSOR)),
            Method::ReviewedWarrant => {
                let profile = self.one("warrant-profile").ok();
                if let Some(policy) = policy {
                    policy.links_to("warrant-profile", profile?).then_some(())?;
                }
                (
                    "review",
                    profile.and_then(|id| docs.get(&id)?.text_field("reviewer_role")),
                )
            }
            Method::SignedTests => {
                let role = match policy {
                    Some(p) => Some(
                        p.fields
                            .get("rules")?
                            .get(self.text_field("rule")?)?
                            .get("role")?
                            .as_str()?,
                    ),
                    None => None,
                };
                ("test", role)
            }
            Method::Custom => {
                let id = self.one(CHECKER_ROLE).ok()?;
                if let Some(policy) = policy {
                    (policy.links_to(CHECKER_ADMISSION, id) && policy.links_to(ADMISSION_ROLE, id))
                        .then_some(())?;
                }
                let roles = docs.get(&id)?.fields.get("definition")?.get("witnesses")?;
                return Some(self.links("witness").any(|edge| {
                    let signer = roles.get(&edge.qualifier).and_then(|r| r.as_str());
                    signer.is_some() && uses(edge.target, signer)
                }));
            }
        };
        Some(self.roles(input).any(|id| uses(id, signer)))
    }

    fn observation_profile<D: Borrow<Document>>(
        &self,
        lookup: impl Fn(Id) -> Option<D>,
    ) -> Option<(Id, science::ObservationRoles)> {
        let rule = self.one(science::RULE_ROLE).ok()?;
        Some((rule, lookup(rule)?.borrow().observation_roles()?))
    }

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
    repeated: BTreeSet<(Id, Id)>,
}

impl RecordedUses {
    fn include(&mut self, rule: &BoundRule<'_>) {
        if let Some((id, claim, roles)) = rule.recorded() {
            self.roles.insert(id, roles.clone());
            self.roles
                .entry(claim)
                .or_default()
                .extend(roles.iter().cloned());
        }
    }

    /// Repeated receipt dependencies do not introduce a second use. A checked
    /// field selection can depend on the input without using its ancestors.
    pub(super) fn follows(&self, id: Id, edge: &Link, field: impl FnOnce(Id) -> bool) -> bool {
        if edge.role == "dependency" && self.repeated.contains(&(id, edge.target)) {
            return false;
        }
        let recorded = self
            .roles
            .get(&id)
            .is_some_and(|roles| roles.contains(&edge.role));
        !recorded || field(edge.target)
    }

    /// Resolve forwarded or indexed arguments against the recipient's own
    /// grants. Audit links carry provenance independently of method admission.
    pub(super) fn resolve<'a>(
        docs: &'a Documents,
        documents: impl Iterator<Item = (&'a Id, &'a Document)> + Clone,
        grants: Option<Rc<science::Grants>>,
        mut budget: usize,
    ) -> Self {
        let lookup = |id| docs.get(&id);
        let mut selected = Self::default();
        let mut audit = false;
        for (&id, arg) in documents.clone() {
            audit |= arg.audit_inputs().next().is_some();
            if let Some(grants) = &grants
                && arg.argument_method() == Some(Method::DefinedRule)
                && let Some(definition) = arg.one(science::RULE_ROLE).ok().and_then(lookup)
                && definition
                    .fields
                    .get("definition")
                    .and_then(|d| d.get("recorded"))
                    .is_some()
                && let Some(claim) = arg.one("claim").ok().and_then(lookup)
                && claim.kind == Kind::Claim
                && claim.same_context(arg)
                && let Ok(rule) = science::bind_rule(
                    science::Engine::new(docs, grants.clone(), claim, budget),
                    arg,
                    id,
                )
            {
                budget -= rule.binding_cost();
                selected.include(&rule);
            }
        }
        if selected.roles.is_empty() && !audit {
            return selected;
        }
        for (&id, doc) in documents {
            if !doc.has_transcript() {
                continue;
            }
            let inputs = active_inputs(doc.roles("argument"), lookup);
            let bound = inputs.iter().any(|id| selected.roles.contains_key(id));
            // A receipt also lists the provenance of its arguments. A flat copy
            // cannot turn a historical reference into a new use.
            let audit_roots = inputs
                .iter()
                .filter_map(|id| lookup(*id))
                .flat_map(Document::audit_inputs);
            let history = input_subset(audit_roots, lookup, |_, _| true, usize::MAX)
                .expect("no additional limit");
            let copies = doc.roles("dependency").filter(|target| {
                if inputs.contains(target) {
                    bound
                } else {
                    history.contains(target)
                }
            });
            selected.repeated.extend(copies.map(|target| (id, target)));
        }
        selected
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct MeasurementUse<'a> {
    pub(super) mode: Option<&'a str>,
    pub(super) event: Option<i64>,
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

/// Within one pinned view a report can be both an outcome and a citation.
/// A restriction on either use must survive the projection to its target.
pub(crate) struct EvidenceUse<'a, F> {
    owner: Option<&'a Document>,
    pub(super) common: MeasurementUse<'a>,
    lookup: F,
    reports: OnceCell<Option<(&'a Document, IdSet)>>,
    sources: OnceCell<IdSet>,
}

impl<'a, F: Fn(Id) -> Option<&'a Document>> EvidenceUse<'a, F> {
    pub(crate) fn new(owner: Option<&'a Document>, common: MeasurementUse<'a>, lookup: F) -> Self {
        Self {
            owner,
            common,
            lookup,
            reports: OnceCell::new(),
            sources: OnceCell::new(),
        }
    }

    pub(crate) fn resolve(owner: Option<&'a Document>, lookup: F) -> Self {
        let common = owner
            .map(|doc| MeasurementUse::for_document(doc, &lookup))
            .unwrap_or_default();
        Self::new(
            owner.filter(|doc| doc.kind == Kind::Argument),
            common,
            lookup,
        )
    }

    fn reports(&self) -> Option<&(&'a Document, IdSet)> {
        self.reports
            .get_or_init(|| {
                let owner = self.owner?;
                let statement =
                    (self.lookup)(owner.one("claim").ok()?).filter(|c| c.report_rule())?;
                let outcomes = MeasurementUse::arguments(owner, &self.lookup)
                    .flatten()
                    .filter(|a| a.argument_method() == Some(Method::DefinedRule))
                    .flat_map(|a| a.roles(OUTCOME))
                    .collect();
                Some((statement, outcomes))
            })
            .as_ref()
    }

    fn report(&self, target: Id) -> Option<(MeasurementUse<'a>, bool)> {
        let (statement, outcomes) = self.reports()?;
        let lookup = &self.lookup;
        let doc = lookup(target)?;
        let (id, report) =
            if doc.kind == Kind::Attestation && doc.text_field("role") == Some(OUTCOME) {
                let id = doc.one("signed-original").ok()?;
                (id, lookup(id)?)
            } else {
                (target, doc)
            };
        if !outcomes.contains(&id)
            || report.kind != Kind::Occurrence
            || !report.same_context(statement)
        {
            return None;
        }
        let sources = self.sources.get_or_init(|| {
            let roots = outcomes
                .iter()
                .filter_map(|&id| lookup(id))
                .chain([*statement])
                .flat_map(|doc| doc.roles("source-input"));
            active_inputs(roots, lookup)
        });
        Some((
            MeasurementUse::from_reading(report),
            sources.contains(&target),
        ))
    }

    pub(crate) fn measurements(
        &self,
        target: Id,
    ) -> impl Iterator<Item = MeasurementUse<'a>> + use<'a, F> {
        let report = self.report(target);
        let common = report.is_none_or(|(_, also_source)| also_source);
        report
            .map(|(reading, _)| reading)
            .into_iter()
            .chain(common.then_some(self.common))
    }

    /// A signed receipt's dependency link is only a shortcut. It can be
    /// ignored for a disjoint outcome if it is not also a cited source.
    pub(super) fn disjoint_outcomes<'b>(
        &'b self,
        notice: super::Notice<'b>,
    ) -> Option<impl Fn(Id) -> bool + 'b> {
        let owner = self.owner?;
        self.reports()?;
        Some(move |target| {
            matches!(self.report(target), Some((reading, false))
            if notice.excludes_current_withdrawal(&owner.scope, reading))
        })
    }
}

/// Search only the active links of an already bounded, in-memory inventory.
pub(super) fn active_inputs<'a>(
    roots: impl IntoIterator<Item = Id>,
    lookup: impl Fn(Id) -> Option<&'a Document>,
) -> IdSet {
    active_subset(roots, lookup, |_| true, usize::MAX).expect("no additional limit")
}

/// Charge every distinct reachable input, including a blob or opaque record.
/// A shortest path of depth d needs at least d + 1 distinct inputs.
pub(super) fn active_subset<'a>(
    roots: impl IntoIterator<Item = Id>,
    lookup: impl Fn(Id) -> Option<&'a Document>,
    include: impl Fn(&Id) -> bool,
    budget: usize,
) -> Option<IdSet> {
    input_subset(
        roots,
        lookup,
        |doc, edge| doc.active_role(&edge.role) && include(&edge.target),
        budget,
    )
}

fn input_subset<'a>(
    roots: impl IntoIterator<Item = Id>,
    lookup: impl Fn(Id) -> Option<&'a Document>,
    include: impl Fn(&Document, &Link) -> bool,
    budget: usize,
) -> Option<IdSet> {
    let mut walk = crate::store::BreadthFirst::new(roots);
    while let Some((id, _)) = walk.pop() {
        if walk.seen.len() > budget {
            return None;
        }
        if let Some(doc) = lookup(id) {
            walk.extend(
                doc.inputs
                    .iter()
                    .filter(|edge| include(doc, edge))
                    .map(|edge| edge.target),
            );
        }
    }
    Some(walk.seen)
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
                    pending.push((doc.one(RECEIPT).ok(), Kind::Assessment));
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
    ) -> Option<Vec<(Id, CoordinateInput)>> {
        use CoordinateInput::*;
        let owner = argument.borrow();
        let claim = owner.one("claim").ok()?;
        let delegated = owner.argument_method() == Some(Method::Delegated);
        let mut inputs = Vec::new();
        if delegated {
            let declared = lookup(claim)?;
            if MeasurementUse::coordinates(declared.borrow()) == MeasurementUse::default() {
                return None;
            }
            inputs.push((claim, Claim));
        }
        for item in Self::arguments(argument.clone(), &lookup) {
            let item = item?;
            let arg = item.borrow();
            arg.same_context(owner).then_some(())?;
            match arg.argument_method()? {
                Method::Delegated => {}
                Method::CertifiedHull => inputs.push((arg.one(PROJECTION).ok()?, Projection)),
                Method::DefinedRule => {
                    let statement = lookup(claim)?;
                    let statement = statement.borrow();
                    if delegated && !arg.calibrated() && !statement.measures() {
                        return None;
                    }
                    let mut readings = if statement.report_rule() {
                        arg.roles(OUTCOME).map(|id| (id, Reading)).collect()
                    } else {
                        arg.observation_profile(&lookup)?.1.inputs(arg)
                    };
                    if readings.is_empty() {
                        return None;
                    }
                    // A delegated calibration was checked on its original argument.
                    if delegated {
                        readings.retain(|&(_, kind)| kind != Calibration);
                    }
                    inputs.extend(readings);
                }
                _ => return None,
            }
        }
        Some(inputs)
    }

    /// Release checks cover declared outcomes even when an open warrant
    /// did not consume them. Only an admitted definition may exempt a signal
    /// from a coordinate requirement, never from concealment.
    pub(crate) fn release_inputs(
        arg: &'a Document,
        lookup: impl Fn(Id) -> Option<&'a Document> + Copy,
        policy: &Document,
        concealed: &BTreeSet<String>,
        outcomes: &mut Vec<Id>,
    ) -> impl Iterator<Item = Self> {
        use CoordinateInput::*;
        let calibrated = arg.calibrated();
        let mut observed = if arg.argument_method() == Some(Method::Delegated) {
            Vec::new()
        } else if calibrated && let Some((id, roles)) = arg.observation_profile(lookup) {
            let admitted = policy.links_to(science::ADMISSION_ROLE, id);
            let mut readings = roles.inputs(arg);
            for edge in arg.inputs.iter().filter(|e| roles.auxiliary(&e.role)) {
                if lookup(edge.target).is_some_and(|doc| {
                    admitted && roles.signal(&edge.role, doc)
                        || !doc.fields.contains_key("mode") && !doc.fields.contains_key("event")
                }) {
                    outcomes.push(edge.target);
                } else {
                    readings.push((edge.target, CalibratedReading));
                }
            }
            readings
        } else {
            Self::coordinate_inputs(arg, lookup).unwrap_or_default()
        };
        let kind = if calibrated {
            CalibratedReading
        } else {
            Reading
        };
        let outcome = arg.outcome_test();
        observed.extend(arg.inputs.iter().filter_map(|edge| {
            (concealed.contains(&edge.role) || outcome(edge)).then_some((edge.target, kind))
        }));
        observed.sort_unstable_by_key(|&(id, _)| id);
        observed.dedup();
        outcomes.extend(
            observed.iter().filter_map(|&(id, kind)| {
                matches!(kind, Reading | CalibratedReading).then_some(id)
            }),
        );
        Self::measurements(arg, observed, lookup)
    }

    fn measurements(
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

    /// A target signature carries its original's use. Unlike an enclosing
    /// premise, a claim on its own does not assert a measured observation.
    pub(crate) fn for_target(target: Id, docs: &'a Documents) -> Self {
        let lookup = |id| docs.get(&id);
        let owner = lookup(target).and_then(|doc| match doc.kind {
            Kind::Attestation => lookup(doc.one("signed-original").ok()?),
            _ => Some(doc),
        });
        owner
            .filter(|doc| doc.kind == Kind::Argument || doc.reading())
            .map(|doc| Self::for_document(doc, lookup))
            .unwrap_or_default()
    }

    /// An argument supplies the coordinates of its checked inputs. A reading
    /// can supply its own, while an unrelated record provides no exclusion.
    pub(crate) fn for_document(
        doc: &'a Document,
        lookup: impl Fn(Id) -> Option<&'a Document>,
    ) -> Self {
        if doc.kind == Kind::Argument {
            Self::for_argument(doc, None, lookup).unwrap_or_default()
        } else {
            Self::from_reading(doc)
        }
    }

    pub(super) fn for_argument(
        argument: &'a Document,
        binding: Option<&BoundRule<'_>>,
        lookup: impl Fn(Id) -> Option<&'a Document>,
    ) -> Option<Self> {
        let inputs = match binding.and_then(BoundRule::observations) {
            Some(roles) => roles.inputs(argument),
            None => Self::coordinate_inputs(argument, &lookup)?,
        };
        Self::for_inputs(argument, inputs, lookup)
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

    pub(super) fn outside_mode(self, required: &str) -> bool {
        self.mode.is_some_and(|mode| mode != required)
    }

    pub(super) fn outside_interval(self, bounds: [i64; 2]) -> bool {
        self.event
            .is_some_and(|event| !(bounds[0]..=bounds[1]).contains(&event))
    }
}

impl EvaluationContext<'_, '_> {
    /// The full walk must check access, limits and availability even along
    /// history links. Only a complete graph can be narrowed without I/O.
    pub(super) fn premise_walk(
        &self,
        root: Id,
        document: Option<&Document>,
        rule: Option<&crate::science::BoundRule<'_>>,
        checked: Option<&IdSet>,
    ) -> Result<(Closure, Option<Closure>)> {
        use crate::{profile::AccessUse, store::EVIDENCE_DEPTH};
        let budget = self.query.budget;
        let docs = self.documents();
        let horizon = self.evidence.horizon;
        let method = document.and_then(Document::argument_method);
        let Some(doc) = document.filter(|doc| {
            doc.kind == Kind::Derivation || method == Some(Method::Delegated) || doc.uses_program()
        }) else {
            return Ok((horizon.evidence_walk(&[root], budget), None));
        };
        let mut envelopes = BTreeMap::new();
        let mut history = false;
        let mut audit = false;
        let full = horizon.walk_sources(
            &[root],
            budget,
            AccessUse::Purpose("read"),
            None,
            |_| true,
            |id, record, _| {
                let headers = if let Some(doc) = docs.get(&id) {
                    history |= doc.has_history();
                    audit |= doc.audit_inputs().next().is_some();
                    vec![record.profile, record.access]
                } else {
                    record.inputs().collect()
                };
                envelopes.insert(id, headers);
                Ok(())
            },
        )?;
        let complete = full.frontier.is_empty();
        // One projection handles both kinds of cut. History can be removed
        // only after a complete access walk. A second use still follows the
        // same record when another path uses only its recorded fields.
        let project =
            |full: &Closure, include: &mut dyn FnMut(Id, &crate::profile::Link) -> bool| {
                Archive::walk_inputs(&[root], budget, EVIDENCE_DEPTH, |id| {
                    ensure!(full.visited.contains(&id), "unavailable premise");
                    let mut inputs = envelopes.get(&id).cloned().unwrap_or_default();
                    if let Some(record) = docs.get(&id) {
                        for edge in &record.inputs {
                            if (!complete || !record.historical(edge)) && include(id, edge) {
                                inputs.push(edge.target);
                            }
                        }
                    }
                    Ok(inputs)
                })
            };
        let full = if complete && history {
            project(&full, &mut |_, _| true)?
        } else {
            full
        };
        // Preserve the gap and its reason, but do not disclose the missing
        // ancestor through diagnostics on a contextual relationship.
        let protect = |mut walk: Closure| {
            use crate::store::DependencyGap::UnavailableInput;
            if !walk.frontier.is_empty()
                && walk
                    .visited
                    .iter()
                    .filter_map(|id| docs.get(id))
                    .any(Document::contextual_relation)
            {
                let previous = walk.frontier.len();
                walk.frontier
                    .retain(|_, reasons| !reasons.contains(&UnavailableInput));
                if previous != walk.frontier.len() {
                    walk.frontier
                        .entry(root)
                        .or_default()
                        .push(UnavailableInput);
                }
            }
            walk
        };
        let mut recorded = RecordedUses::default();
        if let Some(binding) = rule {
            recorded.include(binding);
        } else if complete
            && method == Some(Method::Delegated)
            && let Ok(grants) = self.science_grants()
        {
            recorded = RecordedUses::resolve(
                docs,
                full.visited.iter().filter_map(|id| docs.get_key_value(id)),
                Some(grants),
                budget,
            );
        }
        let selected = checked.filter(|ids| {
            complete
                && doc.kind == Kind::Derivation
                && doc.roles("argument").any(|id| ids.contains(&id))
        });
        if recorded.roles.is_empty() && selected.is_none() && !(audit && complete) {
            return Ok((protect(full), None));
        }
        let mut fields = BTreeSet::new();
        let mut active = project(&full, &mut |id, edge| {
            if complete && audit_role(&edge.role) {
                return false;
            }
            if id == root
                && edge.role == "argument"
                && selected.is_some_and(|ids| ids.contains(&edge.target))
            {
                return false;
            }
            recorded.follows(id, edge, |target| {
                let Some(headers) = envelopes
                    .get(&target)
                    .filter(|headers| headers.iter().all(|h| full.visited.contains(h)))
                else {
                    return true;
                };
                fields.insert(target);
                fields.extend(headers);
                false
            })
        })?;
        active.visited.extend(fields);
        // A cut walk cannot resolve an input skipped by the full walk.
        // Preserve both limits before classifying a read as unavailable.
        for (id, reasons) in &mut active.frontier {
            use crate::store::DependencyGap;
            if let Some(original) = full.frontier.get(id) {
                let limited = |reason| reasons.contains(&reason) || original.contains(&reason);
                *reasons = DependencyGap::reasons(
                    limited(DependencyGap::StepBudget),
                    limited(DependencyGap::DepthLimit),
                );
            }
        }
        Ok((protect(full), Some(protect(active))))
    }
}
