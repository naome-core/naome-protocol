use super::{LabelStanding, RejectionCode, TrainingRejection, TrainingReview};
use crate::evaluation::correction::{MeasurementUse, Notice};
use crate::{
    profile::{Document, Kind, TrainingAccess},
    store::{AccessUse, Archive, InventoryReader, Snapshot},
    wire::{Id, MAX_BYTES},
};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    cell::OnceCell,
    collections::{BTreeMap, BTreeSet},
};

/// Index complete payloads by their advertised digest. A matching descriptor must still
/// materialize successfully before it counts as a verified equivalent at the cutoff.
#[derive(Default)]
pub(super) struct CutoffPayloads {
    descriptors: BTreeMap<String, Vec<Id>>,
    padded_json_blobs: OnceCell<BTreeSet<Id>>,
    json_descriptors: Vec<Id>,
    json_values: OnceCell<BTreeSet<Id>>,
}

fn json_value_id(bytes: &[u8]) -> Option<Id> {
    serde_json::from_slice::<serde::de::IgnoredAny>(bytes).ok()?;
    Some(Id::blob(bytes.trim_ascii()))
}

// Either grant can establish prior exposure. This lookup only disqualifies examples.
fn visible_at_cutoff(
    store: &Archive,
    before: &Snapshot,
    id: Id,
    access: &TrainingAccess<'_>,
) -> Result<Vec<u8>> {
    store
        .resolve(before, id, "read")
        .or_else(|_| store.resolve_for_training(before, id, access))
}

impl CutoffPayloads {
    pub(super) fn load(store: &Archive, before: &Snapshot, access: &TrainingAccess<'_>) -> Self {
        let mut index = Self::default();
        for id in before.records() {
            if let Ok(doc) =
                store.read_with(id, |key| visible_at_cutoff(store, before, key, access))
                && doc.is_chunk_descriptor()
                && let Ok(digest) = doc.field::<String>("sha256")
            {
                index.descriptors.entry(digest).or_default().push(id);
                if doc.subject == "application/json"
                    && doc
                        .field::<u64>("length")
                        .is_ok_and(|n| n <= MAX_BYTES as u64)
                {
                    index.json_descriptors.push(id);
                }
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
        let Some(candidates) = self.descriptors.get(digest) else {
            return Ok(());
        };
        for &id in candidates {
            let inventory = InventoryReader::materialized(store, before);
            let verified = store.read_for_training(before, id, access).and_then(|doc| {
                doc.materialize(u64::MAX, std::io::sink(), |chunk, remaining| {
                    Ok(inventory
                        .resolve_chunk(chunk, remaining, AccessUse::Training(access))?
                        .0)
                })
            });
            if verified.is_ok() {
                anyhow::bail!(TrainingRejection::new(
                    RejectionCode::OutcomeExposed,
                    "outcome evidence visible at the feature cutoff"
                ));
            }
        }
        anyhow::bail!(TrainingRejection::new(
            RejectionCode::InputUnavailable,
            "equivalent outcome payload unavailable at the feature cutoff"
        ))
    }

    /// Compact JSON already has its blob ID in the inventory. Only padded
    /// representations need an additional lookup key for this cutoff.
    fn padded_json_blobs(
        &self,
        store: &Archive,
        before: &Snapshot,
        access: &TrainingAccess<'_>,
    ) -> &BTreeSet<Id> {
        self.padded_json_blobs.get_or_init(|| {
            before
                .objects
                .iter()
                .filter(|id| !id.is_record())
                .filter_map(|&id| {
                    let bytes = visible_at_cutoff(store, before, id, access).ok()?;
                    if bytes.trim_ascii().len() == bytes.len() {
                        return None;
                    }
                    json_value_id(&bytes)
                })
                .collect()
        })
    }

    fn check_json_descriptors(
        &self,
        store: &Archive,
        before: &Snapshot,
        access: &TrainingAccess<'_>,
        value: Id,
    ) -> Result<()> {
        let values = self.json_values.get_or_init(|| {
            self.json_descriptors
                .iter()
                .filter_map(|&id| {
                    let mut bytes = Vec::new();
                    let resolve = |key| visible_at_cutoff(store, before, key, access);
                    let inventory = InventoryReader::materialized(store, before);
                    store
                        .read_with(id, resolve)
                        .ok()?
                        .materialize(MAX_BYTES as u64, &mut bytes, |chunk, remaining| {
                            Ok(inventory
                                .resolve_chunk(chunk, remaining, AccessUse::Purpose("read"))
                                .or_else(|_| {
                                    inventory.resolve_chunk(
                                        chunk,
                                        remaining,
                                        AccessUse::Training(access),
                                    )
                                })?
                                .0)
                        })
                        .ok()?;
                    json_value_id(&bytes)
                })
                .collect()
        });
        ensure!(
            !values.contains(&value),
            TrainingRejection::new(
                RejectionCode::OutcomeExposed,
                "outcome evidence visible at the feature cutoff"
            )
        );
        Ok(())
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
        let inventory = InventoryReader::materialized(store, historical);
        let resolve = |chunk, remaining| {
            Ok(inventory
                .resolve_chunk(chunk, remaining, AccessUse::Training(access))?
                .0)
        };
        if length <= MAX_BYTES as u64 {
            // A payload that fits in a single archive object may also have been deposited raw.
            let mut bytes = Vec::new();
            descriptor.materialize(length, &mut bytes, resolve)?;
            ensure!(
                !before.objects.contains(&Id::blob(&bytes)),
                TrainingRejection::new(
                    RejectionCode::OutcomeExposed,
                    "outcome evidence visible at the feature cutoff"
                )
            );
            if descriptor.subject == "application/json"
                && let Some(inner) = json_value_id(&bytes)
            {
                ensure!(
                    !before.objects.contains(&inner)
                        && !self
                            .padded_json_blobs(store, before, access)
                            .contains(&inner),
                    TrainingRejection::new(
                        RejectionCode::OutcomeExposed,
                        "outcome evidence visible at the feature cutoff"
                    )
                );
                self.check_json_descriptors(store, before, access, inner)?;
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

fn release_warrant_blocked(
    trust: &super::TrainingTrust,
    inventory: &crate::evaluation::ReadInventory,
    endpoints: &[Id; 2],
    scope: &str,
    measurement: MeasurementUse<'_>,
) -> bool {
    inventory.notices.iter().any(|&id| {
        let notice = Notice(&inventory.documents[&id]);
        notice.blocks_use(scope, measurement)
            && notice
                .0
                .roles("target")
                .any(|target| endpoints.contains(&target))
            && !trust
                .signatures_in(inventory, id, scope, "notice")
                .is_empty()
    })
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
    let (_, historical, historical_inventory) =
        historical.as_ref().context("missing receipt inventory")?;
    let mut witnesses = BTreeSet::new();

    ensure!(
        store
            .read_for_training(before, plan, access)
            .is_ok_and(|d| d.kind == Kind::Plan),
        TrainingRejection::new(
            RejectionCode::InputUnavailable,
            "registered forecast plan unavailable at feature cutoff"
        )
    );
    let mut checked_outcomes = BTreeSet::new();
    for &id in arguments {
        let argument = store.read_for_training(historical, id, access)?;
        let witness_id = argument.one("release")?;
        let witness = store.read_for_training(historical, witness_id, access)?;
        let inputs = &historical_inventory.documents;
        let measurements: Vec<_> = if argument.fields.get("method").and_then(Value::as_str)
            == Some("simultaneous-bounds")
        {
            argument
                .roles("reading")
                .map(|id| {
                    inputs
                        .get(&id)
                        .map(MeasurementUse::from_reading)
                        .unwrap_or_default()
                })
                .collect()
        } else {
            vec![MeasurementUse::for_argument(&argument, |id| inputs.get(&id)).unwrap_or_default()]
        };
        ensure!(
            witness.kind == Kind::Occurrence
                && !measurements.is_empty()
                && measurements
                    .iter()
                    .all(|m| m.matches_declared_coordinates(&witness))
                && witness.subject == receipt.subject
                && witness.scope == receipt.scope
                && argument.roles("plan").all(|declared| declared == plan)
                && witness.one("plan")? == plan
                && witness.one("feature-cutoff")? == request.feature_cutoff
                && witness.field::<bool>("concealed")?
                && witness.field::<u64>("sealed")? < witness.field::<u64>("released")?,
            TrainingRejection::new(
                RejectionCode::ReleaseUnverified,
                "missing controlled pre-outcome cutoff"
            )
        );
        let mut blocked = false;
        let signature = trust
            .signatures(witness_id, &witness.scope, "release")
            .into_iter()
            .filter(|id| store.resolve_for_training(historical, *id, access).is_ok())
            .find(|&signature| {
                let inactive = |inventory| {
                    measurements.iter().any(|&measurement| {
                        release_warrant_blocked(
                            trust,
                            inventory,
                            &[witness_id, signature],
                            &witness.scope,
                            measurement,
                        )
                    })
                };
                if inactive(historical_inventory) {
                    return false;
                }
                if request.standing == LabelStanding::Current && inactive(&trust.inventory) {
                    blocked = true;
                    return false;
                }
                true
            })
            .ok_or_else(|| {
                if blocked {
                    TrainingRejection::new(
                        RejectionCode::ReassessmentRequired,
                        "controlled release warrant no longer applies at the label horizon",
                    )
                } else {
                    TrainingRejection::new(
                        RejectionCode::ReleaseUnverified,
                        "no admitted release signature at the receipt horizon",
                    )
                }
            })?;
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
                TrainingRejection::new(
                    RejectionCode::OutcomeExposed,
                    "outcome evidence visible at the feature cutoff"
                )
            );
            ensure!(
                historical.objects.contains(&outcome),
                TrainingRejection::new(
                    RejectionCode::InputUnavailable,
                    "declared outcome evidence unavailable at the receipt horizon"
                )
            );
            if outcome.is_record() {
                let evidence = store.read_for_training(historical, outcome, access)?;
                if evidence.is_chunk_descriptor() {
                    cutoff_payloads
                        .check_descriptor(store, before, historical, access, &evidence)?;
                } else {
                    outcomes.extend(evidence.outcome_inputs());
                }
            } else if !cutoff_payloads.descriptors.is_empty() {
                let bytes = store.resolve_for_training(historical, outcome, access)?;
                cutoff_payloads.check_digest(
                    store,
                    before,
                    access,
                    &hex::encode(Sha256::digest(&bytes)),
                )?;
                if !cutoff_payloads.json_descriptors.is_empty()
                    && let Some(value) = json_value_id(&bytes)
                {
                    cutoff_payloads.check_json_descriptors(store, before, access, value)?;
                }
            }
        }
        witnesses.insert(signature);
    }
    Ok(witnesses)
}
