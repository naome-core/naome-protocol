mod profiles;

use super::{EvidenceView, ReadInventory};
use crate::{
    profile::{Document, Kind, Link},
    store::{Archive, Closure, Snapshot},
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

    pub(crate) fn parse(
        notice: &Document,
        horizon: &crate::store::InventoryReader<'_>,
    ) -> Result<Self> {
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
        store: &Archive,
        snapshot: &Snapshot,
        inventory: &ReadInventory,
        frontier: &mut BTreeSet<Id>,
    ) -> BTreeMap<Id, CorrectionImpact> {
        self.trace_documents(&inventory.documents, frontier, |id| {
            if id.is_record() {
                inventory.documents.contains_key(&id)
            } else {
                store.readable(snapshot, id).is_ok()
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
            if id == self.source
                || matches!(
                    document.kind,
                    Kind::Notice | Kind::Mapping | Kind::Attestation | Kind::Policy
                )
            {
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
        if premises.frontier.is_empty() && !premises.visited.contains(&self.source) {
            return Ok(CorrectionImpact::Outside);
        }
        let mut impact = CorrectionImpact::Outside;
        let mut seen = BTreeSet::new();
        let mut pending = roots.to_vec();
        while let Some(id) = pending.pop() {
            if !seen.insert(id) {
                continue;
            }
            if !premises.visited.contains(&id) {
                // An unreadable record might lead to the corrected source. A blob has no outgoing edges.
                if premises.frontier.contains_key(&id) && (id.is_record() || id == self.source) {
                    impact = impact.max(CorrectionImpact::Open);
                }
                continue;
            }
            if id == self.source {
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
                    if !Self::dependency_edge(document, edge) {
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
            if impact == CorrectionImpact::Affected {
                break;
            }
        }
        Ok(impact)
    }
}

pub(crate) type CorrectionKeys = BTreeMap<String, BTreeMap<Id, BTreeSet<String>>>;

pub(crate) fn correction_keys(policy: &Document) -> Result<CorrectionKeys> {
    match policy.fields.get("input_correction_keys") {
        Some(_) => policy.field("input_correction_keys"),
        None => Ok(BTreeMap::new()),
    }
}

pub(crate) fn correction_signature(
    view: &EvidenceView<'_, '_>,
    keys: &CorrectionKeys,
    id: Id,
    notice: &Document,
) -> Option<Id> {
    let versions = keys.get(&notice.scope)?;
    view.signature(
        id,
        &notice.scope,
        "input-correction",
        versions.get(&notice.one("source-version").ok()?)?,
    )
}

pub(crate) struct AdmittedCorrection {
    pub id: Id,
    pub signature: Id,
    pub correction: DependencyCorrection,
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
            if let Some(signature) = correction_signature(view, keys, id, notice) {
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
