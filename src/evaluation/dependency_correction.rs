use super::{EvidenceView, Method};
use crate::{
    profile::{Document, Kind, Link, PublicKey},
    science::{SelectorRule, SelectorScope as Scope},
    store::{Closure, InventoryReader, ReadBudget},
    wire::Id,
};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

const ACTION: &str = "correct-input";

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CorrectionImpact {
    #[default]
    Outside,
    Open,
    Affected,
}

pub(crate) struct DependencyCorrection<'a> {
    notice: &'a Document,
    pub(super) source: Id,
    scope: Option<Scope>,
    rule: Option<SelectorRule<'a>>,
}

impl<'a> DependencyCorrection<'a> {
    pub(crate) fn is_correction(notice: &Document) -> bool {
        notice.kind == Kind::Notice && notice.text_field("action") == Some(ACTION)
    }

    pub(crate) fn parse(notice: &'a Document, horizon: &InventoryReader<'_>) -> Result<Self> {
        anyhow::ensure!(Self::is_correction(notice), "expected an input correction");
        let source = notice.one("source-version")?;
        let source_readable = horizon.readable(source).is_ok();
        let evidence_readable = notice
            .one("evidence")
            .is_ok_and(|id| horizon.readable(id).is_ok());
        let scope = if source_readable && evidence_readable && !notice.has_role("calibration") {
            notice
                .field::<Scope>("coverage")
                .ok()
                .filter(|scope| scope.bound(notice, |id| horizon.readable(id).is_ok()))
        } else {
            None
        };
        Ok(Self {
            notice,
            source,
            scope,
            rule: None,
        })
    }

    pub(super) fn comparison(&self) -> Option<(Id, bool)> {
        self.scope
            .as_ref()
            .map(|s| (s.profile, self.rule.is_some()))
    }

    pub(super) fn selector_inputs(
        &self,
        horizon: &InventoryReader<'_>,
        policy: &Document,
        budget: usize,
    ) -> Option<BTreeSet<Id>> {
        let method = self.scope.as_ref()?.profile;
        if !policy
            .roles(crate::science::SELECTOR_ROLE)
            .any(|id| id == method)
        {
            return None;
        }
        let walk = horizon.evidence_walk(&[method], budget, |_, _| false);
        walk.frontier.is_empty().then_some(walk.visited)
    }

    /// Full lineage is required to read a selector. A superseded definition
    /// only affects today's comparison if another active edge also reaches it.
    fn selector_premises(
        &self,
        view: EvidenceView<'_, '_>,
        inputs: BTreeSet<Id>,
    ) -> Option<BTreeSet<Id>> {
        let docs = &view.inventory.documents;
        if !inputs.iter().filter_map(|id| docs.get(id)).any(|doc| {
            doc.inputs
                .iter()
                .any(|e| doc.dependency_role(e) == crate::profile::DependencyRole::History)
        }) {
            return Some(inputs);
        }
        let active = crate::store::Archive::walk_inputs(
            &[self.scope.as_ref()?.profile],
            inputs.len(),
            crate::store::EVIDENCE_DEPTH,
            |id| {
                if !id.is_record() {
                    return Ok(vec![]);
                }
                let doc = docs
                    .get(&id)
                    .ok_or_else(|| anyhow::anyhow!("missing selector input"))?;
                let grant = view.horizon.read_access(id, true)?;
                Ok([*crate::profile::PROFILE_ID, grant]
                    .into_iter()
                    .chain(doc.active_links().map(|edge| edge.target))
                    .collect())
            },
        )
        .ok()?;
        active.frontier.is_empty().then_some(active.visited)
    }

    /// A failed or unavailable comparison leaves the signed correction in
    /// force. It can never count as a proof of disjointness.
    pub(super) fn bind(
        &mut self,
        view: EvidenceView<'a, '_>,
        policy: &Document,
        budget: usize,
        inputs: BTreeSet<Id>,
        bytes: &ReadBudget,
        corrected: impl FnOnce(&BTreeSet<Id>) -> bool,
    ) {
        let notice = self.notice;
        let Some(scope) = &self.scope else {
            return;
        };
        let Some(inputs) = self.selector_premises(view, inputs) else {
            return;
        };
        if inputs.contains(&self.source) || corrected(&inputs) {
            return;
        }
        let Ok(keys) = policy.role_keys() else {
            return;
        };
        if let Some(trusted) = keys.get("notice") {
            for (id, _) in view.inventory.matching_notices(&inputs) {
                let challenge = &view.inventory.documents[&id];
                if !Self::is_correction(challenge)
                    && challenge.scope == notice.scope
                    && !matches!(
                        view.inventory.notice_signature(
                            id,
                            Some(trusted),
                            super::MeasurementUse::default()
                        ),
                        Ok(None)
                    )
                {
                    return;
                }
            }
        }
        // The premise walk and the calculation have separate step limits,
        // as in standalone calculations. All uses share one program budget.
        self.rule = SelectorRule::bind(
            view,
            policy,
            notice,
            scope,
            bytes.shared_allowance(),
            budget.min(super::MAX_EVALUATION_STEPS),
        )
        .ok();
    }

    /// None means no direct use. A proven disjoint selection is an explicit
    /// Outside result. Audits also follow their observation's own dependencies.
    fn trace_document(
        &self,
        id: Id,
        doc: &Document,
        docs: &BTreeMap<Id, Document>,
        readable: impl Fn(Id) -> bool,
        mut follow: impl FnMut(&Link) -> bool,
        mut descend: impl FnMut(Id),
    ) -> Option<CorrectionImpact> {
        if doc.kind == Kind::Notice {
            return None;
        }
        let audit = doc.kind == Kind::Derivation && doc.has_role("audit-source");
        let whole = std::cell::LazyCell::new(|| doc.reads_whole_source(self.source, docs));
        let overlaps = |edge: &Link| {
            if edge.role != "source-input" || *whole {
                return None;
            }
            let rule = self.rule.as_ref()?;
            let scope = serde_json::from_str::<Scope>(&edge.qualifier).ok()?;
            if scope.profile != self.scope.as_ref()?.profile || !scope.bound(doc, &readable) {
                return None;
            }
            rule.overlaps(id, &scope.selector, doc).ok()
        };
        let mut direct = None;
        for edge in &doc.inputs {
            if !doc.is_premise(edge) || !follow(edge) {
                continue;
            }
            // An audit can read more than the observation's declared locator.
            if audit
                && edge.role == "observation"
                && docs.get(&edge.target).is_some_and(|observation| {
                    observation.kind == Kind::Occurrence
                        && !observation.has_source_window(docs)
                        && observation
                            .roles("source-input")
                            .any(|id| id == self.source)
                })
            {
                direct = direct.max(Some(CorrectionImpact::Open));
            }
            if edge.target != self.source {
                descend(edge.target);
                continue;
            }
            direct = direct.max(Some(match overlaps(edge) {
                Some(true) => CorrectionImpact::Affected,
                Some(false) => CorrectionImpact::Outside,
                None => CorrectionImpact::Open,
            }));
        }
        direct
    }

    /// Apply the field-profile rules only to the supplied candidate graph. Availability is
    /// either checked directly or proved by the caller's complete, public custody traversal.
    pub(super) fn trace_documents(
        &self,
        docs: &BTreeMap<Id, Document>,
        frontier: &mut BTreeSet<Id>,
        available: impl Fn(Id) -> bool,
    ) -> BTreeMap<Id, CorrectionImpact> {
        let mut impacts = BTreeMap::new();
        let mut dependents = BTreeMap::<Id, Vec<Id>>::new();
        let mut checked = BTreeSet::new();
        for (&id, document) in docs {
            if id == self.source {
                continue;
            }
            if let Some(impact) = self.trace_document(
                id,
                document,
                docs,
                &available,
                |edge| {
                    if checked.insert(edge.target) && !available(edge.target) {
                        frontier.insert(edge.target);
                    }
                    true
                },
                |target| dependents.entry(target).or_default().push(id),
            ) {
                impacts.insert(id, impact);
            }
        }
        Self::propagate(impacts, dependents)
    }

    fn propagate(
        mut impacts: BTreeMap<Id, CorrectionImpact>,
        dependents: BTreeMap<Id, Vec<Id>>,
    ) -> BTreeMap<Id, CorrectionImpact> {
        let mut pending: Vec<_> = impacts.keys().copied().collect();
        while let Some(parent) = pending.pop() {
            let impact = impacts[&parent];
            for &child in dependents.get(&parent).into_iter().flatten() {
                if impacts.get(&child).is_some_and(|&old| old >= impact) {
                    continue;
                }
                impacts.insert(child, impact);
                pending.push(child);
            }
        }
        impacts
    }

    pub(crate) fn exposure(
        &self,
        view: &EvidenceView<'_, '_>,
        roots: &[Id],
        premises: &Closure,
    ) -> Result<CorrectionImpact> {
        self.exposure_where(view, roots, premises, |_, _| true)
    }

    pub(crate) fn exposure_where(
        &self,
        view: &EvidenceView<'_, '_>,
        roots: &[Id],
        premises: &Closure,
        follow: impl Fn(Id, &Link) -> bool,
    ) -> Result<CorrectionImpact> {
        let mut impact = CorrectionImpact::Outside;
        self.visit_exposure(view, roots, premises, follow, |_, direct, _| {
            impact = impact.max(direct);
            impact != CorrectionImpact::Affected
        })?;
        Ok(impact)
    }

    /// Visit each reachable dependency once. The visitor can stop on a decisive
    /// overlap or retain the edges to attribute an impact to several roots.
    fn visit_exposure(
        &self,
        view: &EvidenceView<'_, '_>,
        roots: &[Id],
        premises: &Closure,
        follow: impl Fn(Id, &Link) -> bool,
        mut visit: impl FnMut(Id, CorrectionImpact, &[Id]) -> bool,
    ) -> Result<()> {
        if premises.frontier.is_empty() && !premises.visited.contains(&self.source) {
            return Ok(());
        }
        crate::store::reachable(roots.iter().copied(), |id, pending| {
            let mut impact = CorrectionImpact::Outside;
            let start = pending.len();
            if !premises.visited.contains(&id) {
                // An unreadable record might lead to the corrected source. A blob has no outgoing edges.
                if premises.frontier.contains_key(&id) && (id.is_record() || id == self.source) {
                    impact = CorrectionImpact::Open;
                }
            } else if id == self.source {
                impact = CorrectionImpact::Open;
            } else if id.is_record() {
                let docs = &view.inventory.documents;
                let read;
                let document = match docs.get(&id) {
                    Some(document) => document,
                    None => {
                        read = view.horizon.read(id)?;
                        &read
                    }
                };
                impact = self
                    .trace_document(
                        id,
                        document,
                        docs,
                        |key| view.horizon.readable(key).is_ok(),
                        |edge| follow(id, edge),
                        |target| pending.push(target),
                    )
                    .unwrap_or_default();
            }
            if !visit(id, impact, &pending[start..]) {
                pending.clear();
            }
            Ok(())
        })?;
        Ok(())
    }
}

pub(crate) type CorrectionKeys =
    BTreeMap<String, BTreeMap<Id, crate::profile::unique_json::UniqueSet<PublicKey>>>;

pub(crate) fn correction_keys(policy: &Document) -> Result<CorrectionKeys> {
    policy.field_or_default("input_correction_keys")
}

impl<'a> EvidenceView<'a, '_> {
    pub(super) fn correction_signature(
        &self,
        keys: &CorrectionKeys,
        id: Id,
        notice: &Document,
    ) -> Option<Id> {
        let trusted = keys
            .get(&notice.scope)?
            .get(&notice.one("source-version").ok()?)?;
        self.signature(id, &notice.scope, "input-correction", &trusted.0)
    }

    /// Keep a signed amendment of a definition or its sources from justifying
    /// another correction's exclusion. Never recursively run the other selector.
    pub(super) fn signed_corrections<'b>(
        &'b self,
        keys: &'b CorrectionKeys,
        inputs: Option<&'b BTreeSet<Id>>,
    ) -> impl Iterator<Item = (Id, Id, &'a Document)> + 'b {
        self.inventory.notices.iter().filter_map(move |&id| {
            let notice = &self.inventory.documents[&id];
            if !DependencyCorrection::is_correction(notice)
                || inputs
                    .is_some_and(|set| !notice.roles("source-version").any(|id| set.contains(&id)))
            {
                return None;
            }
            Some((id, self.correction_signature(keys, id, notice)?, notice))
        })
    }
}

/// Corrections evaluated by a signed assessment on its own evidence and policy.
pub(super) struct ForwardedCorrections {
    pub(super) receipt: Id,
    authorities: BTreeSet<(Id, Id)>,
    pub(super) transcript: super::Receipt,
}

impl ForwardedCorrections {
    pub(super) fn from_argument(
        view: &super::EvaluationContext<'_, '_>,
        argument: &Document,
    ) -> Option<Self> {
        if argument.argument_method()? != Method::Delegated {
            return None;
        }
        let receipt = argument.one("receipt").ok()?;
        let document = view.doc(receipt, Kind::Assessment).ok()?;
        if document.one("policy").ok() != Some(view.policy_id) {
            return None;
        }
        view.signed(receipt, &document.scope, "assessor").ok()?;
        let transcript = super::replay::delegated_transcript(document).ok()??;
        if !transcript.horizon_complete
            || transcript.argument_evidence.is_empty()
            || transcript.applicable_notices.is_empty()
        {
            return None;
        }
        let prior = view
            .evidence
            .horizon
            .linked_snapshot(document.one("snapshot").ok()?)
            .ok()?;
        let authorities = transcript
            .checks
            .iter()
            .filter_map(|check| {
                let [notice, signature] = check.inputs.as_slice() else {
                    return None;
                };
                (check.test == "input correction authority"
                    && check.status == super::Status::Pass
                    && transcript.applicable_notices.contains(notice)
                    && transcript.visible_notices.contains(notice)
                    && prior.objects.contains(notice)
                    && prior.objects.contains(signature))
                .then_some((*notice, *signature))
            })
            .collect();
        Some(Self {
            receipt,
            authorities,
            transcript,
        })
    }

    pub(super) fn covers(
        &self,
        entry: &AdmittedCorrection<'_>,
        view: &EvidenceView<'_, '_>,
        argument: Id,
        premises: &Closure,
    ) -> Result<bool> {
        if !self.authorities.contains(&(entry.id, entry.signature)) {
            return Ok(false);
        }
        // A complete native report binds the exact arguments and witness pairs.
        // Every other premise still needs checking at the new horizon.
        let impact =
            entry
                .correction
                .exposure_where(view, &[argument], premises, |owner, edge| {
                    owner != self.receipt
                        || !matches!(edge.role.as_str(), "argument" | "source-witness")
                })?;
        Ok(impact == CorrectionImpact::Outside)
    }
}

pub(crate) struct AdmittedCorrection<'a> {
    pub id: Id,
    pub signature: Id,
    pub correction: DependencyCorrection<'a>,
}

impl super::EvaluationContext<'_, '_> {
    /// Check every correction before deciding on a report or interpretation.
    /// Alternative signatures for one report share the same source comparisons.
    pub(super) fn blocked(
        &self,
        dependent: Id,
        premises: &Closure,
        scope: &str,
        measurement: super::MeasurementUse<'_>,
        impacts: &mut Vec<CorrectionImpact>,
        trace: &mut super::Trace,
    ) -> Result<bool> {
        let mut blocked = false;
        for (index, entry) in self.input_corrections.iter().enumerate() {
            if index == impacts.len() {
                impacts.push(
                    entry
                        .correction
                        .exposure(&self.evidence, &[dependent], premises)?,
                );
            }
            if entry.blocks_use(impacts[index], dependent, None, premises, trace) {
                trace.other_corrections.insert(entry.id);
                blocked = true;
            }
        }
        // An overlapping correction must not suppress a second notice.
        blocked |= self.challenged(scope, &premises.visited, |_| [measurement], trace)?;
        Ok(blocked)
    }
}

impl AdmittedCorrection<'_> {
    /// One decision updates both the stored check and the independent
    /// coverage report, also for notices the caller did not yet know about.
    pub(super) fn blocks_use(
        &self,
        impact: CorrectionImpact,
        dependent: Id,
        alternative: Option<(Id, Id)>,
        premises: &Closure,
        trace: &mut super::Trace,
    ) -> bool {
        if impact == CorrectionImpact::Outside {
            return false;
        }
        let mut inputs = vec![self.id, self.signature, dependent];
        let (overlap, uncertain) = if let Some((profile, condition)) = alternative {
            inputs.extend([profile, condition]);
            (
                "admitted correction overlaps this review alternative",
                "review alternative cannot exclude the corrected source scope",
            )
        } else {
            (
                "admitted notice overlaps a declared source dependency",
                "declared input coverage cannot exclude this correction",
            )
        };
        if impact == CorrectionImpact::Affected {
            trace.receipt.applicable_notices.insert(self.id);
            trace.receipt.check(
                "input correction applicability",
                super::Status::Pass,
                overlap,
                &inputs,
            );
        } else {
            trace.coverage.unresolved_notice.insert(self.id);
            trace.receipt.frontier.extend(premises.frontier.keys());
            trace
                .receipt
                .unknown("input correction applicability", uncertain, &inputs);
        }
        true
    }

    /// Apply the common premises to every alternative and propagate local impacts
    /// only to the cases that use them, including when reviews share ancestry.
    pub(super) fn review_cases(
        &self,
        view: &EvidenceView<'_, '_>,
        reviews: &super::ReviewDependencies,
        premises: &Closure,
        trace: &mut super::Trace,
        pending: &mut BTreeSet<Id>,
    ) -> Result<bool> {
        let mut roots = vec![reviews.argument];
        for (&condition, records) in &reviews.cases {
            roots.push(condition);
            roots.extend(records);
        }
        let mut direct = BTreeMap::new();
        let mut dependents = BTreeMap::<Id, Vec<Id>>::new();
        self.correction.visit_exposure(
            view,
            &roots,
            premises,
            |id, edge| reviews.shared_edge(id, edge),
            |id, impact, children| {
                if impact != CorrectionImpact::Outside {
                    direct.insert(id, impact);
                }
                for child in children {
                    dependents.entry(*child).or_default().push(id);
                }
                true
            },
        )?;
        let impacts = DependencyCorrection::propagate(direct, dependents);
        let shared = impacts.get(&reviews.argument).copied().unwrap_or_default();
        let mut attributed = false;
        for (condition, records) in &reviews.cases {
            let impact = records
                .iter()
                .chain([condition])
                .filter_map(|id| impacts.get(id))
                .copied()
                .fold(shared, CorrectionImpact::max);
            let condition = *condition;
            if !self.blocks_use(
                impact,
                reviews.argument,
                Some((reviews.profile, condition)),
                premises,
                trace,
            ) {
                continue;
            }
            pending.insert(condition);
            let mut key = super::OpenTaskKey::new(
                "reassess-alternative",
                Some(reviews.argument),
                &[self.id, reviews.profile],
            );
            key.condition = Some(condition);
            trace
                .receipt
                .open(key, "reassess the indicated review alternatives");
            attributed = true;
        }
        Ok(attributed)
    }
}

pub(crate) fn admitted_corrections<'a>(
    view: &EvidenceView<'a, '_>,
    keys: &CorrectionKeys,
    policy: &Document,
    budget: usize,
    bytes: &ReadBudget,
) -> Result<Vec<AdmittedCorrection<'a>>> {
    let mut admitted = Vec::new();
    if keys.is_empty() {
        return Ok(admitted);
    }
    let mut corrected = BTreeSet::new();
    for (id, signature, notice) in view.signed_corrections(keys, None) {
        let correction = DependencyCorrection::parse(notice, view.horizon)?;
        corrected.insert(correction.source);
        admitted.push(AdmittedCorrection {
            id,
            signature,
            correction,
        });
    }
    for entry in &mut admitted {
        let correction = &mut entry.correction;
        if let Some(inputs) = correction.selector_inputs(view.horizon, policy, budget) {
            correction.bind(*view, policy, budget, inputs, bytes, |active| {
                !active.is_disjoint(&corrected)
            });
        }
    }
    Ok(admitted)
}
