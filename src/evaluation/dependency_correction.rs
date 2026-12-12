mod profiles;

use super::{EvidenceView, Method, ReadInventory};
use crate::{
    profile::{Document, Kind, Link, PublicKey},
    store::{Closure, InventoryReader},
    wire::Id,
};
use anyhow::Result;
use profiles::{Scope, Selector};
use std::collections::{BTreeMap, BTreeSet};

const ACTION: &str = "correct-input";

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CorrectionImpact {
    #[default]
    Outside,
    Open,
    Affected,
}

pub(crate) struct DependencyCorrection {
    source: Id,
    scope: Option<Selector>,
}

impl DependencyCorrection {
    pub(crate) fn is_correction(notice: &Document) -> bool {
        notice.kind == Kind::Notice
            && notice.fields.get("action").and_then(|value| value.as_str()) == Some(ACTION)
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
                    .and_then(|scope| scope.bind(notice, |id| horizon.readable(id).is_ok()))
            } else {
                None
            };
        Ok(Self { source, scope })
    }

    fn dependency_edge(document: &Document, edge: &Link) -> bool {
        document.kind != Kind::Notice
            && matches!(
                document.dependency_role(edge),
                crate::profile::DependencyRole::Evidence | crate::profile::DependencyRole::Outcome
            )
    }

    fn edge_impact(
        &self,
        document: &Document,
        edge: &Link,
        readable: impl FnOnce(Id) -> bool,
    ) -> Option<CorrectionImpact> {
        if edge.target != self.source {
            return None;
        }
        let impact = match (&self.scope, edge.role.as_str()) {
            (Some(correction), "source-input") => serde_json::from_str::<Scope>(&edge.qualifier)
                .ok()
                .and_then(|scope| scope.bind(document, readable))
                .map(|usage| correction.overlap(&usage))
                .unwrap_or(CorrectionImpact::Open),
            _ => CorrectionImpact::Open,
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
                if let Some(impact) = self.edge_impact(document, edge, &mut available) {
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
                match impacts.entry(child) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(impact);
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry)
                        if *entry.get() < impact =>
                    {
                        entry.insert(impact);
                    }
                    _ => continue,
                }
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
                    if let Some(direct) =
                        self.edge_impact(document, edge, |id| view.horizon.readable(id).is_ok())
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
            .store
            .linked_snapshot_in(view.horizon, document.one("snapshot").ok()?)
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
        entry: &AdmittedCorrection,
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

pub(crate) struct AdmittedCorrection {
    pub id: Id,
    pub signature: Id,
    pub correction: DependencyCorrection,
}

impl AdmittedCorrection {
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

pub(crate) fn admitted_corrections(
    view: &EvidenceView<'_, '_>,
    keys: &CorrectionKeys,
) -> Result<Vec<AdmittedCorrection>> {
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
                admitted.push(AdmittedCorrection {
                    id,
                    signature,
                    correction: DependencyCorrection::parse(notice, view.horizon)?,
                });
            }
        }
    }
    Ok(admitted)
}
