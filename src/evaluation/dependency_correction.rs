use super::{EvidenceView, Method, ReadInventory};
use crate::{
    profile::{Document, Kind, Link, PublicKey},
    science::{SelectorRule, SelectorScope as Scope},
    store::{Closure, InventoryReader},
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
    source: Id,
    scope: Option<Scope>,
    rule: Option<Box<SelectorRule<'a>>>,
}

impl<'a> DependencyCorrection<'a> {
    pub(crate) fn is_correction(notice: &Document) -> bool {
        notice.kind == Kind::Notice && notice.text_field("action") == Some(ACTION)
    }

    pub(crate) fn parse(notice: &Document, horizon: &InventoryReader<'_>) -> Result<Self> {
        anyhow::ensure!(Self::is_correction(notice), "expected an input correction");
        let source = notice.one("source-version")?;
        let source_readable = horizon.readable(source).is_ok();
        let evidence_readable = notice
            .one("evidence")
            .is_ok_and(|id| horizon.readable(id).is_ok());
        let scope =
            if source_readable && evidence_readable && notice.roles("calibration").next().is_none()
            {
                notice
                    .field::<Scope>("coverage")
                    .ok()
                    .filter(|scope| scope.bound(notice, |id| horizon.readable(id).is_ok()))
            } else {
                None
            };
        Ok(Self {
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
        let walk = horizon
            .evidence_walk(&[method], budget, |_, _| false)
            .closure;
        (walk.frontier.is_empty() && !walk.visited.contains(&self.source)).then_some(walk.visited)
    }

    /// A failed or unavailable comparison leaves the signed correction in
    /// force. It can never count as a proof of disjointness.
    pub(super) fn bind(
        &mut self,
        notice: &'a Document,
        view: EvidenceView<'a, '_>,
        policy: &Document,
        budget: usize,
    ) {
        if let Some(inputs) = self.selector_inputs(view.horizon, policy, budget) {
            self.bind_checked(notice, view, policy, budget, &inputs);
        }
    }

    pub(super) fn bind_checked(
        &mut self,
        notice: &'a Document,
        view: EvidenceView<'a, '_>,
        policy: &Document,
        budget: usize,
        inputs: &BTreeSet<Id>,
    ) {
        let Some(Scope {
            profile: method,
            selector,
        }) = &self.scope
        else {
            return;
        };
        let Ok(keys) = policy.field::<super::RoleKeys>("keys") else {
            return;
        };
        if let Some(trusted) = keys.get("notice") {
            for (id, _) in view.inventory.matching_notices(inputs) {
                let challenge = &view.inventory.documents[&id];
                if !Self::is_correction(challenge)
                    && challenge.scope == notice.scope
                    && view
                        .signature(id, &notice.scope, "notice", trusted)
                        .is_some()
                {
                    return;
                }
            }
        }
        // A signed amendment of a definition or its sources cannot justify
        // excluding another correction. Avoid recursive selector decisions.
        let Ok(keys) = correction_keys(policy) else {
            return;
        };
        for &id in &view.inventory.notices {
            let other = &view.inventory.documents[&id];
            if Self::is_correction(other)
                && other
                    .roles("source-version")
                    .any(|target| inputs.contains(&target))
                && correction_signature(
                    view.horizon,
                    &keys,
                    id,
                    other,
                    view.inventory.attestations(id),
                )
                .is_some()
            {
                return;
            }
        }
        // The premise walk and the calculation have separate step limits,
        // as in standalone calculations. All uses share one program budget.
        self.rule = SelectorRule::bind(
            &view.inventory.documents,
            policy,
            notice,
            *method,
            selector,
            (!self.source.is_record())
                .then(|| view.horizon.archive.size(self.source).ok())
                .flatten(),
            budget.min(super::MAX_EVALUATION_STEPS),
        )
        .ok()
        .map(Box::new);
    }

    fn dependency_edge(document: &Document, edge: &Link) -> bool {
        document.kind != Kind::Notice && document.is_premise(edge)
    }

    /// An audit can inspect more than a reported scalar's declared locator.
    /// Attribute that extra dependency to the audit, leaving other uses of
    /// the original observation under their own selectors.
    fn whole_source_audit(
        &self,
        document: &Document,
        edge: &Link,
        docs: &BTreeMap<Id, Document>,
    ) -> bool {
        edge.role == "observation"
            && document.kind == Kind::Derivation
            && document.roles("audit-source").next().is_some()
            && docs.get(&edge.target).is_some_and(|observation| {
                observation.kind == Kind::Occurrence
                    && !observation.fields.contains_key("byte_range")
                    && observation
                        .roles("source-input")
                        .any(|id| id == self.source)
            })
    }

    fn edge_impact(
        &self,
        document: &Document,
        edge: &Link,
        docs: &BTreeMap<Id, Document>,
        readable: impl FnOnce(Id) -> bool,
    ) -> Option<CorrectionImpact> {
        if edge.target != self.source {
            return None;
        }
        if document.reads_whole_source(self.source, docs) {
            return Some(CorrectionImpact::Open);
        }
        let compare = || {
            let rule = self.rule.as_ref()?;
            let scope = serde_json::from_str::<Scope>(&edge.qualifier).ok()?;
            if edge.role != "source-input"
                || scope.profile != self.scope.as_ref()?.profile
                || !scope.bound(document, readable)
            {
                return None;
            }
            rule.overlaps(&scope.selector, document.fields.get("byte_range"))
                .ok()
        };
        let impact = match compare() {
            Some(true) => CorrectionImpact::Affected,
            Some(false) => CorrectionImpact::Outside,
            None => CorrectionImpact::Open,
        };
        Some(impact)
    }

    pub(crate) fn downstream(
        &self,
        horizon: &InventoryReader<'_>,
        inventory: &ReadInventory,
        frontier: &mut BTreeSet<Id>,
    ) -> BTreeMap<Id, CorrectionImpact> {
        self.trace_documents(&inventory.documents, frontier, |id| {
            if id.is_record() {
                inventory.documents.contains_key(&id)
            } else {
                horizon.readable(id).is_ok()
            }
        })
    }

    /// Apply the field-profile rules only to the supplied candidate graph. Availability is
    /// either checked directly or proved by the caller's complete, public custody traversal.
    pub(super) fn trace_documents(
        &self,
        docs: &BTreeMap<Id, Document>,
        frontier: &mut BTreeSet<Id>,
        mut available: impl FnMut(Id) -> bool,
    ) -> BTreeMap<Id, CorrectionImpact> {
        let mut impacts = BTreeMap::new();
        let mut dependents = BTreeMap::<Id, Vec<Id>>::new();
        let mut checked = BTreeSet::new();
        for (&id, document) in docs {
            if id == self.source {
                continue;
            }
            for edge in &document.inputs {
                if !Self::dependency_edge(document, edge) {
                    continue;
                }
                if checked.insert(edge.target) && !available(edge.target) {
                    frontier.insert(edge.target);
                }
                if self.whole_source_audit(document, edge, docs) {
                    let stored = impacts.entry(id).or_insert(CorrectionImpact::Open);
                    *stored = (*stored).max(CorrectionImpact::Open);
                }
                if let Some(impact) = self.edge_impact(document, edge, docs, &mut available) {
                    let stored = impacts.entry(id).or_insert(impact);
                    *stored = (*stored).max(impact);
                } else {
                    dependents.entry(edge.target).or_default().push(id);
                }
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
        let mut seen = BTreeSet::new();
        let mut pending = roots.to_vec();
        while let Some(id) = pending.pop() {
            if !seen.insert(id) {
                continue;
            }
            let mut impact = CorrectionImpact::Outside;
            let start = pending.len();
            if !premises.visited.contains(&id) {
                // An unreadable record might lead to the corrected source. A blob has no outgoing edges.
                if premises.frontier.contains_key(&id) && (id.is_record() || id == self.source) {
                    impact = impact.max(CorrectionImpact::Open);
                }
            } else if id == self.source {
                impact = impact.max(CorrectionImpact::Open);
            } else if id.is_record() {
                let read;
                let document = match view.inventory.documents.get(&id) {
                    Some(document) => document,
                    None => {
                        read = view.horizon.read(id)?;
                        &read
                    }
                };
                for edge in &document.inputs {
                    if !Self::dependency_edge(document, edge) || !follow(id, edge) {
                        continue;
                    }
                    if self.whole_source_audit(document, edge, &view.inventory.documents) {
                        impact = impact.max(CorrectionImpact::Open);
                    }
                    if let Some(direct) =
                        self.edge_impact(document, edge, &view.inventory.documents, |id| {
                            view.horizon.readable(id).is_ok()
                        })
                    {
                        impact = impact.max(direct);
                    } else {
                        pending.push(edge.target);
                    }
                }
            }
            if !visit(id, impact, &pending[start..]) {
                break;
            }
        }
        Ok(())
    }
}

pub(crate) type CorrectionKeys = BTreeMap<String, BTreeMap<Id, BTreeSet<PublicKey>>>;

pub(crate) fn correction_keys(policy: &Document) -> Result<CorrectionKeys> {
    match policy.fields.get("input_correction_keys") {
        Some(_) => policy.field("input_correction_keys"),
        None => Ok(BTreeMap::new()),
    }
}

pub(super) fn correction_signature<'a>(
    horizon: &InventoryReader<'_>,
    keys: &CorrectionKeys,
    id: Id,
    notice: &Document,
    mut candidates: impl Iterator<Item = (Id, &'a Document)>,
) -> Option<Id> {
    let trusted = keys
        .get(&notice.scope)?
        .get(&notice.one("source-version").ok()?)?;
    horizon.resolve(id).ok()?;
    candidates.find_map(|(signature, document)| {
        crate::profile::verify_attestation(
            document,
            id,
            &notice.scope,
            "input-correction",
            crate::profile::RESEARCH_POLICY,
            trusted,
        )
        .is_ok()
        .then_some(signature)
    })
}

/// Corrections evaluated by a signed assessment on its own evidence and policy.
pub(super) struct ForwardedCorrections {
    pub(super) receipt: Id,
    authorities: BTreeSet<(Id, Id)>,
    arguments: BTreeSet<Id>,
    witnesses: BTreeSet<super::SourceUse>,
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
        let transcript = super::replay::delegated_transcript(document).ok()??;
        if document.one("policy").ok() != Some(view.policy_id)
            || !transcript.horizon_complete
            || transcript.argument_evidence.is_empty()
            || transcript.applicable_notices.is_empty()
        {
            return None;
        }
        view.signed(receipt, &document.scope, "assessor").ok()?;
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
            arguments: transcript
                .argument_evidence
                .iter()
                .map(|p| p.argument)
                .collect(),
            witnesses: transcript.contributing_sources(),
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
        // Additional premises retain their own correction exposure at the new horizon.
        let impact =
            entry
                .correction
                .exposure_where(view, &[argument], premises, |owner, edge| {
                    if owner != self.receipt {
                        return true;
                    }
                    match edge.role.as_str() {
                        "argument" => !self.arguments.contains(&edge.target),
                        "source-witness" => !edge.qualifier.parse().is_ok_and(|source| {
                            self.witnesses.contains(&super::SourceUse {
                                record: edge.target,
                                source,
                            })
                        }),
                        _ => true,
                    }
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
    pub(super) fn corrections_block(
        &self,
        dependent: Id,
        premises: &Closure,
        impacts: &mut Vec<CorrectionImpact>,
        out: &mut super::Receipt,
        withdrawals: &mut super::WithdrawalChecks,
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
            if entry.blocks_use(impacts[index], dependent, premises, out) {
                withdrawals.other_corrections.insert(entry.id);
                blocked = true;
            }
        }
        Ok(blocked)
    }
}

impl AdmittedCorrection<'_> {
    pub(super) fn blocks_use(
        &self,
        impact: CorrectionImpact,
        dependent: Id,
        premises: &Closure,
        out: &mut super::Receipt,
    ) -> bool {
        let inputs = [self.id, self.signature, dependent];
        match impact {
            CorrectionImpact::Outside => return false,
            CorrectionImpact::Affected => {
                out.applicable_notices.insert(self.id);
                out.check(
                    "input correction applicability",
                    super::Status::Pass,
                    "admitted notice overlaps a declared source dependency",
                    &inputs,
                );
            }
            CorrectionImpact::Open => {
                out.frontier.extend(premises.frontier.keys());
                out.unknown(
                    "input correction applicability",
                    "declared input coverage cannot exclude this correction",
                    &inputs,
                );
            }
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
        out: &mut super::Receipt,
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
            let inputs = [
                self.id,
                self.signature,
                reviews.argument,
                reviews.profile,
                condition,
            ];
            match impact {
                CorrectionImpact::Outside => continue,
                CorrectionImpact::Affected => {
                    out.applicable_notices.insert(self.id);
                    out.check(
                        "input correction applicability",
                        super::Status::Pass,
                        "admitted correction overlaps this review alternative",
                        &inputs,
                    );
                }
                CorrectionImpact::Open => {
                    out.unknown(
                        "input correction applicability",
                        "review alternative cannot exclude the corrected source scope",
                        &inputs,
                    );
                }
            }
            pending.insert(condition);
            let mut key = super::OpenTaskKey::new(
                "reassess-alternative",
                Some(reviews.argument),
                &[self.id, reviews.profile],
            );
            key.condition = Some(condition);
            out.open(key, "reassess the indicated review alternatives");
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
) -> Result<Vec<AdmittedCorrection<'a>>> {
    let mut admitted = Vec::new();
    if !keys.is_empty() {
        for &id in &view.inventory.notices {
            let notice = &view.inventory.documents[&id];
            if !DependencyCorrection::is_correction(notice) {
                continue;
            }
            if let Some(signature) = correction_signature(
                view.horizon,
                keys,
                id,
                notice,
                view.inventory.attestations(id),
            ) {
                let mut correction = DependencyCorrection::parse(notice, view.horizon)?;
                correction.bind(notice, *view, policy, budget);
                admitted.push(AdmittedCorrection {
                    id,
                    signature,
                    correction,
                });
            }
        }
    }
    Ok(admitted)
}
