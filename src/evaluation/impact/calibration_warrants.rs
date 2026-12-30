//! Dependencies introduced by a calibration correction after the original measurement.
use super::{CalibrationIdentities, EvidenceView, MeasurementUse, Notice, ReadInventory};
use crate::prelude::*;

pub(super) struct CalibrationWarrants<'a> {
    corrections: BTreeMap<Id, Vec<(Id, &'a Document)>>,
    arguments: BTreeMap<Id, Vec<(Id, MeasurementUse<'a>)>>,
}

impl<'a> CalibrationWarrants<'a> {
    pub(super) fn new(inventory: &'a ReadInventory, challenge: Notice<'_>) -> Self {
        let docs = &inventory.documents;
        let mut corrections = BTreeMap::<_, Vec<_>>::new();
        let mut arguments = BTreeMap::<_, Vec<_>>::new();
        for (id, notice @ Notice(doc)) in inventory.calibration_notices() {
            if notice.in_scope(&challenge.0.scope) && doc.has_role("calibration") {
                for premise in std::iter::once(id).chain(doc.roles("evidence")) {
                    corrections.entry(premise).or_default().push((id, doc));
                }
            }
        }
        // Every candidate correction is in the challenge's scope. Bind the
        // challenged uses once for both direct and linked calibrations.
        if !corrections.is_empty() {
            for (&id, doc) in docs {
                if doc.kind == Kind::Argument
                    && let Ok(source) = doc.one("calibration")
                {
                    let usage = MeasurementUse::calibration_use(doc, docs.get(&source));
                    if challenge.action() != Some("withdraw")
                        || !challenge.excludes_current_withdrawal(&challenge.0.scope, usage)
                    {
                        arguments.entry(source).or_default().push((id, usage));
                    }
                }
            }
        }
        Self {
            corrections,
            arguments,
        }
    }

    pub(super) fn users(
        &self,
        premise: Id,
        evidence: &EvidenceView<'_, '_>,
        identities: &CalibrationIdentities,
        budget: usize,
        frontier: &mut IdSet,
    ) -> Result<IdSet> {
        let mut users = BTreeSet::new();
        let docs = &evidence.inventory.documents;
        let signed_correction = docs.get(&premise).and_then(|signature| {
            let id = signature.one("signed-original").ok()?;
            let &(_, correction) = self
                .corrections
                .get(&id)?
                .iter()
                .find(|(notice, _)| *notice == id)?;
            let signer = signature
                .attested_by(id, &correction.scope, "calibration", None)
                .ok()?;
            Some((id, correction, Some(signer)))
        });
        for (id, correction, signer) in self
            .corrections
            .get(&premise)
            .into_iter()
            .flatten()
            .map(|&(id, doc)| (id, doc, None))
            .chain(signed_correction)
        {
            let (Ok(cal), Ok(limits), Ok(_)) = (
                correction.one("calibration"),
                Notice(correction).calibration_limits(),
                correction.one("evidence"),
            ) else {
                frontier.insert(id);
                continue;
            };
            let uses = |source| self.arguments.get(&source).into_iter().flatten().copied();
            for (arg, usage) in uses(cal) {
                if docs[&arg].scope == correction.scope && !limits.excludes_measurement(usage) {
                    users.insert(arg);
                }
            }
            // Only a policy-admitted identity and correction may reach a different calibration.
            let Some((_, recipients, keys)) = identities.linked(Notice(correction)) else {
                continue;
            };
            if signer.is_some_and(|key| !keys.contains(&key)) {
                continue;
            }
            let candidates = recipients
                .values()
                .flat_map(|proof| uses(proof.recipient))
                .map(|(id, _)| id);
            users.extend(
                identities
                    .affected_uses(evidence, id, correction, candidates, budget, None)?
                    .collect_into(frontier),
            );
        }
        Ok(users)
    }
}
