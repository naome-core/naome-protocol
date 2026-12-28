//! Admission of evidence that two calibration records describe the same physical event.
use super::{
    Status,
    correction::{LinkedCalibrationNotice, MeasurementUse, WithdrawalApplicability},
    inventory::EvidenceView,
};
use crate::{
    profile::{CALIBRATION_EVENT_IDENTITY, Document, Kind, RoleKeys},
    store::DependencyWalk,
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

impl EvidenceView<'_, '_> {
    fn calibration(&self, id: Id) -> Result<&Document> {
        let doc = self
            .inventory
            .documents
            .get(&id)
            .context("unavailable calibration endpoint")?;
        ensure!(
            doc.kind == Kind::Calibration,
            "wrong calibration endpoint kind"
        );
        Ok(doc)
    }

    fn check_inventory(&self, head: Id, calibration: Id, original: Id) -> Result<String> {
        let manifest = self.horizon.linked_snapshot(head)?;
        ensure!(
            manifest.objects.contains(&calibration) && manifest.objects.contains(&original),
            "calibration or original outside its asserted inventory"
        );
        self.horizon.resolve(original)?;
        Ok(manifest.source.clone())
    }
}

#[derive(Default)]
pub(crate) struct CalibrationIdentities {
    // At most one admitted recipient per source calibration and recipient scope.
    pub(super) by_source: BTreeMap<Id, BTreeMap<String, AdmittedIdentity>>,
    pub(super) foreign_keys: RoleKeys,
}

#[derive(Default)]
struct IdentityStanding {
    support: Option<AdmittedIdentity>,
    conflict: bool,
    pending: bool,
}

pub(super) struct AdmittedIdentity {
    pub source_scope: String,
    pub recipient: Id,
    pub mode: String,
    pub inputs: BTreeSet<Id>,
}

#[derive(Default)]
pub(super) struct LinkedUses<'a> {
    pub(super) witnesses: BTreeMap<Id, (Id, &'a AdmittedIdentity)>,
    affected: BTreeSet<Id>,
    pub(super) unknown: BTreeSet<Id>,
    pub(super) evidence: DependencyWalk,
}

impl LinkedUses<'_> {
    pub(super) fn collect_into(self, frontier: &mut BTreeSet<Id>) -> BTreeSet<Id> {
        frontier.extend(self.evidence.closure.frontier.into_keys());
        frontier.extend(self.unknown);
        self.affected
    }
}

impl CalibrationIdentities {
    pub(crate) fn admit(
        evidence: &EvidenceView<'_, '_>,
        policy: &Document,
        budget: usize,
    ) -> Result<Self> {
        let Some(foreign_keys) = policy.fields.get("foreign_calibration_keys") else {
            return Ok(Self::default());
        };
        let foreign_keys: RoleKeys = crate::profile::unique_json::sets(foreign_keys)?;
        let keys = policy.role_keys()?;
        let mut result = Self {
            foreign_keys,
            ..Self::default()
        };
        let Some(identity_keys) = keys.get("calibration-identity") else {
            return Ok(result);
        };
        let mut decisions = BTreeMap::<_, BTreeMap<Id, IdentityStanding>>::new();
        for &check in evidence.inventory.identity_checks()? {
            let assertion = &evidence.inventory.documents[&check];
            let Some((claim, [source, recipient])) = endpoints(evidence, assertion) else {
                continue;
            };
            let Ok(from) = evidence.calibration(source) else {
                continue;
            };
            if !result.foreign_keys.contains_key(&from.scope) {
                continue;
            }
            let to = evidence.calibration(recipient);
            if to.as_ref().is_ok_and(|to| to.scope != assertion.scope) || source == recipient {
                continue;
            }
            let scope = [&from.scope, &assertion.scope];
            let endpoints = [source, recipient];
            let Some(signature) = evidence
                .signatures(
                    check,
                    &assertion.scope,
                    "calibration-identity",
                    identity_keys,
                )
                .find(|&signature| {
                    !challenged(
                        evidence,
                        scope,
                        endpoints,
                        &[check, signature, claim].into(),
                        &keys,
                    )
                })
            else {
                continue;
            };
            let slot = decisions
                .entry((source, &assertion.scope))
                .or_default()
                .entry(recipient)
                .or_default();
            match assertion.field::<Status>("status") {
                Ok(Status::Fail) => slot.conflict = true,
                Ok(Status::Unknown) => slot.pending = true,
                Ok(Status::Pass) => {
                    match verify_check(evidence, [check, signature], endpoints, assertion, budget) {
                        Ok(proof)
                            if !challenged(evidence, scope, endpoints, &proof.inputs, &keys) =>
                        {
                            slot.support.get_or_insert(proof);
                        }
                        _ => slot.pending = true,
                    }
                }
                _ => {}
            }
        }
        for ((source, scope), targets) in decisions {
            // A second supported endpoint always conflicts. A pending
            // alternative blocks admission until it has been refuted.
            let mut candidates = targets
                .into_values()
                .filter(|s| s.support.is_some() || s.pending && !s.conflict);
            if let Some(selected) = candidates.next()
                && !selected.conflict
                && candidates.next().is_none()
                && let Some(proof) = selected.support
            {
                result
                    .by_source
                    .entry(source)
                    .or_default()
                    .insert(scope.clone(), proof);
            }
        }
        Ok(result)
    }

    pub(super) fn affected_uses(
        &self,
        evidence: &EvidenceView<'_, '_>,
        notice_id: Id,
        notice: &Document,
        candidates: impl IntoIterator<Item = Id>,
        budget: usize,
        previous: Option<&BTreeSet<Id>>,
    ) -> Result<LinkedUses<'_>> {
        let mut uses = LinkedUses::default();
        let Some(linked) = LinkedCalibrationNotice::parse(notice) else {
            return Ok(uses);
        };
        let Some(recipients) = self.by_source.get(&linked.source) else {
            return Ok(uses);
        };
        let Some(signature) = self.foreign_keys.get(&notice.scope).and_then(|keys| {
            let mut signatures =
                evidence.signatures(notice_id, &notice.scope, linked.signature_role(), keys);
            let first = signatures.next()?;
            // Retain a still admitted witness from the signed decision.
            previous
                .and_then(|prior| {
                    std::iter::once(first)
                        .chain(signatures)
                        .find(|sig| prior.contains(sig))
                })
                .or(Some(first))
        }) else {
            return Ok(uses);
        };
        let docs = &evidence.inventory.documents;
        let mut measurements = Vec::new();
        for id in candidates {
            let Some(document) = docs.get(&id) else {
                continue;
            };
            let Some(proof) = recipients.get(&document.scope) else {
                continue;
            };
            if proof.source_scope != notice.scope
                || document.one("calibration").ok() != Some(proof.recipient)
            {
                continue;
            }
            let measurement = match document.kind {
                Kind::Argument if document.calibrated() => {
                    MeasurementUse::for_argument(document, |reading| docs.get(&reading))
                }
                Kind::Occurrence if document.fields.contains_key("gauge") => {
                    Some(MeasurementUse::from_reading(document))
                }
                _ => None,
            };
            let Some(measurement) = measurement else {
                continue;
            };
            let coordinates = measurement.required();
            if matches!(coordinates, Ok((mode, _)) if mode != proof.mode) {
                continue;
            }
            uses.witnesses.insert(proof.recipient, (signature, proof));
            if coordinates.is_err() {
                uses.unknown.insert(id);
            } else {
                match linked.applicability(measurement) {
                    WithdrawalApplicability::Applies => {
                        uses.affected.insert(id);
                    }
                    WithdrawalApplicability::Unknown(_) => {
                        uses.unknown.insert(id);
                    }
                    WithdrawalApplicability::Excluded => continue,
                }
            }
            measurements.push(measurement);
        }
        if uses.affected.is_empty() && uses.unknown.is_empty() {
            return Ok(uses);
        }
        linked.verify_evidence(measurements, |id| {
            docs.get(&id).context("notice evidence unavailable")
        })?;
        uses.evidence = evidence
            .horizon
            .evidence_walk(&[notice_id, signature], budget, |_, _| false);
        if !uses.evidence.closure.frontier.is_empty() {
            uses.affected.clear();
        }
        Ok(uses)
    }
}

fn endpoints(view: &EvidenceView<'_, '_>, assertion: &Document) -> Option<(Id, [Id; 2])> {
    let id = assertion.one("claim").ok()?;
    let claim = view.inventory.documents.get(&id)?;
    if claim.kind != Kind::Claim
        || claim.builtin_predicate() != Some(CALIBRATION_EVENT_IDENTITY)
        || claim.text_field("granularity") != Some("execution")
        || !claim.same_context(assertion)
    {
        return None;
    }
    Some((
        id,
        [
            claim.one("source-calibration").ok()?,
            claim.one("recipient-calibration").ok()?,
        ],
    ))
}

fn verify_check(
    view: &EvidenceView<'_, '_>,
    witnesses: [Id; 2],
    [source, recipient]: [Id; 2],
    assertion: &Document,
    budget: usize,
) -> Result<AdmittedIdentity> {
    ensure!(
        assertion.field::<&str>("coverage")? == "complete"
            && !assertion.field::<&str>("basis")?.trim().is_empty(),
        "identity check lacks a reason or a closed search scope"
    );
    let from = view.calibration(source)?;
    let to = view.calibration(recipient)?;
    let mode: String = from.field("mode")?;
    let time_basis: &str = from.field("event_time_basis")?;
    ensure!(
        !mode.is_empty()
            && !time_basis.is_empty()
            && to.field::<&str>("event_time_basis")? == time_basis
            && to.field::<&str>("mode")? == mode,
        "calibration modes or time axes are incompatible"
    );
    let unit = from.field::<&str>("unit")?;
    ensure!(
        !unit.trim().is_empty() && to.text_field("unit") == Some(unit),
        "calibration units are incompatible"
    );
    let source_original = assertion.one("source-evidence")?;
    let recipient_original = assertion.one("recipient-evidence")?;
    ensure!(
        source_original != recipient_original
            && ![source, recipient].contains(&source_original)
            && ![source, recipient].contains(&recipient_original),
        "distinct original evidence is required"
    );
    let source_inventory =
        view.check_inventory(assertion.one("source-inventory")?, source, source_original)?;
    let recipient_inventory = view.check_inventory(
        assertion.one("recipient-inventory")?,
        recipient,
        recipient_original,
    )?;
    ensure!(
        source_inventory != recipient_inventory,
        "expected two archive sources"
    );
    let proof = view
        .horizon
        .explain(&witnesses, "read", budget, crate::store::EVIDENCE_DEPTH);
    ensure!(
        proof.frontier.is_empty(),
        "identity has an unavailable dependency"
    );
    Ok(AdmittedIdentity {
        source_scope: from.scope.clone(),
        recipient,
        mode,
        inputs: proof.visited,
    })
}

fn challenged(
    view: &EvidenceView<'_, '_>,
    scopes: [&String; 2],
    endpoints: [Id; 2],
    inputs: &BTreeSet<Id>,
    keys: &RoleKeys,
) -> bool {
    let Some(trusted) = keys.get("notice") else {
        return false;
    };
    view.inventory
        .matching_notices(inputs)
        .any(|(id, targets)| {
            let notice = &view.inventory.documents[&id];
            scopes.contains(&&notice.scope)
                && matches!(
                    notice.text_field("action"),
                    Some("withdraw" | "challenge" | "replace")
                )
                && targets.iter().any(|target| !endpoints.contains(target))
                && !matches!(
                    view.inventory.notice_signature(
                        id,
                        Some(trusted),
                        super::MeasurementUse::default()
                    ),
                    Ok(None)
                )
        })
}
