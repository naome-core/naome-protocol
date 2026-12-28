//! Dependencies introduced by a calibration correction after the original measurement.
use super::{
    CalibrationIdentities, DependencyCorrection, Document, EvidenceView, Id, Kind, MeasurementUse,
    Notice,
};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct CalibrationWarrants<'a> {
    corrections: BTreeMap<Id, Vec<(Id, &'a Document)>>,
    arguments: BTreeMap<Id, Vec<Id>>,
}

impl<'a> CalibrationWarrants<'a> {
    pub(super) fn new(docs: &'a BTreeMap<Id, Document>, notice: Notice<'_>) -> Self {
        let mut corrections = BTreeMap::<_, Vec<_>>::new();
        let mut arguments = BTreeMap::<_, Vec<_>>::new();
        for (&id, doc) in docs {
            if doc.kind == Kind::Notice
                && notice.in_scope(&doc.scope)
                && !DependencyCorrection::is_correction(doc)
                && doc.roles("calibration").next().is_some()
            {
                for premise in std::iter::once(id).chain(doc.roles("evidence")) {
                    corrections.entry(premise).or_default().push((id, doc));
                }
            } else if doc.kind == Kind::Argument
                && let Ok(source) = doc.one("calibration")
            {
                arguments.entry(source).or_default().push(id);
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
        challenge: Notice<'_>,
        evidence: &EvidenceView<'_, '_>,
        identities: &CalibrationIdentities,
        budget: usize,
        frontier: &mut BTreeSet<Id>,
    ) -> Result<BTreeSet<Id>> {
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
            let within_challenge = |coordinates| {
                challenge.action() != Some("withdraw")
                    || !challenge.excludes_current_withdrawal(&correction.scope, coordinates)
            };
            for &arg in self.arguments.get(&cal).into_iter().flatten() {
                let argument = &docs[&arg];
                let coordinates = MeasurementUse::calibration_use(argument, docs.get(&cal));
                if argument.scope == correction.scope
                    && !limits.excludes_measurement(coordinates)
                    && within_challenge(coordinates)
                {
                    users.insert(arg);
                }
            }
            // Only a policy-admitted identity and correction may reach a different calibration.
            if let Some(key) = signer
                && !identities
                    .foreign_keys
                    .get(&correction.scope)
                    .is_some_and(|trusted| trusted.contains(&key))
            {
                continue;
            }
            let Some(recipients) = identities.by_source.get(&cal) else {
                continue;
            };
            let candidates = recipients
                .values()
                .flat_map(|proof| {
                    self.arguments
                        .get(&proof.recipient)
                        .into_iter()
                        .flatten()
                        .copied()
                })
                .filter(|arg| {
                    let argument = &docs[arg];
                    let cal = argument
                        .one("calibration")
                        .ok()
                        .and_then(|id| docs.get(&id));
                    within_challenge(MeasurementUse::calibration_use(argument, cal))
                });
            users.extend(
                identities
                    .affected_uses(evidence, id, correction, candidates, budget, None)?
                    .collect_into(frontier),
            );
        }
        Ok(users)
    }
}
