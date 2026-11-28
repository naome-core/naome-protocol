use super::TrainingReview;
use crate::{
    profile::{Document, Kind, TrainingAccess},
    store::{Archive, Snapshot},
    wire::{Id, MAX_BYTES},
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Index complete payloads by their advertised digest. A matching descriptor must still
/// materialize successfully before it counts as a verified equivalent at the cutoff.
#[derive(Default)]
pub(super) struct CutoffPayloads(BTreeMap<String, Vec<Id>>);

impl CutoffPayloads {
    pub(super) fn load(store: &Archive, before: &Snapshot) -> Self {
        let mut index = Self::default();
        for id in before.records() {
            if let Ok(doc) = store.read(before, id, "read")
                && doc.is_chunk_descriptor()
                && let Ok(digest) = doc.field::<String>("sha256")
            {
                index.0.entry(digest).or_default().push(id);
            }
        }
        index
    }

    fn check_digest(
        &self,
        store: &Archive,
        before: &Snapshot,
        access: &TrainingAccess<'_>,
        digest: &str,
    ) -> Result<()> {
        let Some(candidates) = self.0.get(digest) else {
            return Ok(());
        };
        for &id in candidates {
            let verified = store.read_for_training(before, id, access).and_then(|doc| {
                doc.materialize(u64::MAX, std::io::sink(), |chunk| {
                    store.resolve_for_training(before, chunk, access)
                })
            });
            if verified.is_ok() {
                anyhow::bail!("outcome evidence visible at the feature cutoff");
            }
        }
        anyhow::bail!("equivalent outcome payload unavailable at the feature cutoff")
    }

    fn check_descriptor(
        &self,
        store: &Archive,
        before: &Snapshot,
        historical: &Snapshot,
        access: &TrainingAccess<'_>,
        descriptor: &Document,
    ) -> Result<()> {
        let length: u64 = descriptor.field("length")?;
        let resolve = |chunk| store.resolve_for_training(historical, chunk, access);
        if length <= MAX_BYTES as u64 {
            // A payload that fits in a single archive object may also have been deposited raw.
            let mut bytes = Vec::new();
            descriptor.materialize(length, &mut bytes, resolve)?;
            ensure!(
                !before.objects.contains(&Id::blob(&bytes)),
                "outcome evidence visible at the feature cutoff"
            );
            if descriptor.subject == "application/json" {
                // Surrounding JSON whitespace does not conceal an otherwise identical value.
                let inner = bytes.trim_ascii();
                if inner.len() < bytes.len()
                    && serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).is_ok()
                {
                    ensure!(
                        !before.objects.contains(&Id::blob(inner)),
                        "outcome evidence visible at the feature cutoff"
                    );
                }
            }
        } else {
            descriptor.materialize(length, std::io::sink(), resolve)?;
        }
        self.check_digest(
            store,
            before,
            access,
            &descriptor.field::<String>("sha256")?,
        )
    }
}

pub(super) fn witnesses(
    review: &TrainingReview<'_>,
    receipt: &Document,
    arguments: &[Id],
) -> Result<BTreeSet<Id>> {
    let TrainingReview {
        store,
        before,
        request,
        trust,
        historical,
        access,
        cutoff_payloads,
        ..
    } = review;
    let Some(plan) = request.forecast_plan else {
        return Ok(BTreeSet::new());
    };
    let (_, historical, _) = historical.as_ref().context("missing receipt inventory")?;
    let mut witnesses = BTreeSet::new();

    ensure!(
        store
            .read_for_training(before, plan, access)
            .is_ok_and(|d| d.kind == Kind::Plan),
        "registered forecast plan unavailable at feature cutoff"
    );
    let mut checked_outcomes = BTreeSet::new();
    for &id in arguments {
        let argument = store.read_for_training(historical, id, access)?;
        let witness_id = argument.one("release")?;
        let witness = store.read_for_training(historical, witness_id, access)?;
        ensure!(
            witness.kind == Kind::Occurrence
                && witness.subject == receipt.subject
                && witness.scope == receipt.scope
                && witness.one("plan")? == plan
                && witness.one("feature-cutoff")? == request.feature_cutoff
                && witness.field::<bool>("concealed")?
                && witness.field::<u64>("sealed")? < witness.field::<u64>("released")?,
            "missing controlled pre-outcome cutoff"
        );
        let signature = trust
            .signatures(witness_id, &witness.scope, "release")
            .into_iter()
            .find(|id| store.resolve_for_training(historical, *id, access).is_ok())
            .context("no admitted release signature at the receipt horizon")?;
        let mut outcomes: Vec<_> = argument.outcome_inputs().collect();
        ensure!(
            !outcomes.is_empty(),
            "argument has no declared outcome evidence"
        );
        while let Some(outcome) = outcomes.pop() {
            if !checked_outcomes.insert(outcome) {
                continue;
            }
            ensure!(
                !before.objects.contains(&outcome),
                "outcome evidence visible at the feature cutoff"
            );
            ensure!(
                historical.objects.contains(&outcome),
                "declared outcome evidence unavailable at the receipt horizon"
            );
            if outcome.is_record() {
                let evidence = store.read_for_training(historical, outcome, access)?;
                if evidence.is_chunk_descriptor() {
                    cutoff_payloads
                        .check_descriptor(store, before, historical, access, &evidence)?;
                } else {
                    outcomes.extend(evidence.outcome_inputs());
                }
            } else if !cutoff_payloads.0.is_empty() {
                let bytes = store.resolve_for_training(historical, outcome, access)?;
                cutoff_payloads.check_digest(
                    store,
                    before,
                    access,
                    &hex::encode(Sha256::digest(&bytes)),
                )?;
            }
        }
        witnesses.insert(signature);
    }
    Ok(witnesses)
}
