use super::{LabelStanding, RejectionCode, TrainingRejection, TrainingReview};
use crate::evaluation::correction::{MeasurementUse, Notice};
use crate::{
    evaluation::Method,
    payload::PayloadCheckOutcome,
    profile::{Document, Kind, TrainingAccess},
    store::{AccessUse, Archive, InventoryReader, Snapshot},
    wire::{Id, MAX_BYTES},
};
use anyhow::{Context, Result, ensure};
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
    formatted_json_blobs: OnceCell<JsonComparisons>,
    json_descriptors: Vec<Id>,
    json_files: OnceCell<JsonComparisons>,
}

/// A verified non-JSON input cannot match. A missing input might have matched
/// before withdrawal, so it prevents a negative result but never proves exposure.
#[derive(Default)]
struct JsonComparisons {
    values: BTreeSet<Id>,
    incomplete: bool,
}

impl JsonComparisons {
    fn scan(keys: impl Iterator<Item = Result<Option<Id>>>) -> Self {
        let mut index = Self::default();
        for key in keys {
            match key {
                Ok(Some(id)) => {
                    index.values.insert(id);
                }
                Ok(None) => {}
                Err(error) => {
                    // A structurally invalid descriptor cannot represent a file.
                    index.incomplete |= error.downcast_ref::<PayloadCheckOutcome>()
                        != Some(&PayloadCheckOutcome::InvalidDescriptor);
                }
            }
        }
        index
    }
}

/// Comparison only. Validate before stripping whitespace so invalid tokens cannot
/// join. Keep string escapes, number spellings, key order and duplicate keys intact.
fn json_comparison_id(mut bytes: Vec<u8>) -> Option<Id> {
    serde_json::from_str::<serde::de::IgnoredAny>(std::str::from_utf8(&bytes).ok()?).ok()?;
    let mut quoted = false;
    let mut escaped = false;
    bytes.retain(|&byte| {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b' ' | b'\t' | b'\r' | b'\n' if !quoted => return false,
            _ => {}
        }
        true
    });
    Some(Id::blob(&bytes))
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

fn outcome_exposed() -> TrainingRejection {
    TrainingRejection::new(
        RejectionCode::OutcomeExposed,
        "outcome evidence visible at the feature cutoff",
    )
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
                if doc.declares_json()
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
                anyhow::bail!(outcome_exposed());
            }
        }
        anyhow::bail!(TrainingRejection::new(
            RejectionCode::InputUnavailable,
            "equivalent outcome payload unavailable at the feature cutoff"
        ))
    }

    /// Compact JSON already has its blob ID in the inventory. Only formatted
    /// representations need an additional lookup key for this cutoff.
    fn formatted_json_blobs(
        &self,
        store: &Archive,
        before: &Snapshot,
        access: &TrainingAccess<'_>,
    ) -> &JsonComparisons {
        self.formatted_json_blobs.get_or_init(|| {
            let blobs = before.objects.iter().filter(|id| !id.is_record());
            JsonComparisons::scan(blobs.map(|&id| {
                let bytes = visible_at_cutoff(store, before, id, access)?;
                if !bytes.iter().any(u8::is_ascii_whitespace) {
                    return Ok(None);
                }
                Ok(json_comparison_id(bytes).filter(|key| *key != id))
            }))
        })
    }

    fn json_files(
        &self,
        store: &Archive,
        before: &Snapshot,
        access: &TrainingAccess<'_>,
    ) -> &JsonComparisons {
        self.json_files.get_or_init(|| {
            let inventory = InventoryReader::materialized(store, before);
            JsonComparisons::scan(self.json_descriptors.iter().map(|&id| {
                let mut bytes = Vec::new();
                let resolve = |key| visible_at_cutoff(store, before, key, access);
                store.read_with(id, resolve)?.materialize(
                    MAX_BYTES as u64,
                    &mut bytes,
                    |chunk, remaining| {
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
                    },
                )?;
                Ok(json_comparison_id(bytes))
            }))
        })
    }

    fn check_json(
        &self,
        store: &Archive,
        before: &Snapshot,
        access: &TrainingAccess<'_>,
        bytes: Vec<u8>,
    ) -> Result<()> {
        let Some(value) = json_comparison_id(bytes) else {
            return Ok(());
        };
        // A known match takes precedence over gaps elsewhere in the inventory.
        ensure!(!before.objects.contains(&value), outcome_exposed());
        let blobs = self.formatted_json_blobs(store, before, access);
        ensure!(!blobs.values.contains(&value), outcome_exposed());
        let files = self.json_files(store, before, access);
        ensure!(!files.values.contains(&value), outcome_exposed());
        ensure!(
            !blobs.incomplete && !files.incomplete,
            TrainingRejection::new(
                RejectionCode::InputUnavailable,
                "incomplete JSON comparison at the feature cutoff"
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
                outcome_exposed()
            );
            if descriptor.declares_json() {
                self.check_json(store, before, access, bytes)?;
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
        let measurements: Vec<_> = if argument.argument_method() == Some(Method::SimultaneousBounds)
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
            ensure!(!before.objects.contains(&outcome), outcome_exposed());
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
            } else {
                let bytes = store.resolve_for_training(historical, outcome, access)?;
                if !cutoff_payloads.descriptors.is_empty() {
                    cutoff_payloads.check_digest(
                        store,
                        before,
                        access,
                        &hex::encode(Sha256::digest(&bytes)),
                    )?;
                }
                cutoff_payloads.check_json(store, before, access, bytes)?;
            }
        }
        witnesses.insert(signature);
    }
    Ok(witnesses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_comparison_removes_only_inter_token_whitespace() {
        let key = |bytes: &[u8]| json_comparison_id(bytes.to_vec());
        let compact = br#"{"a b":["a\" b","c\\","x\\\" y",1e+2],"a b":null}"#;
        let formatted = br#" {
            "a b" : [ "a\" b", "c\\" , "x\\\" y" , 1e+2 ],
            "a b": null
        } "#;
        assert_ne!(Id::blob(compact), Id::blob(formatted));
        assert_eq!(key(formatted), Some(Id::blob(compact)));
        assert_eq!(key(b"\t[1,\r\n2] "), key(b"[1,2]"));
        assert_ne!(key(br#""a\" b""#), key(br#""a\"b""#));
        assert_ne!(key(b"1.0"), key(b"1"));
        assert_ne!(key(br#""\u0061""#), key(br#""a""#));
        assert_ne!(key(br#"{"a":1,"b":2}"#), key(br#"{"b":2,"a":1}"#));
        for invalid in [
            b"1 2".as_slice(),
            b"[tr ue]",
            b"\"unterminated",
            b"\"\xff\"",
        ] {
            assert_eq!(key(invalid), None);
        }
    }
}
