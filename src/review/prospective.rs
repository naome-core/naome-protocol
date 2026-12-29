use super::{Rejection, RejectionCode::*, ReviewStanding, ReviewView, Reviewer};
use crate::evaluation::correction::{CoordinateInput, MeasurementUse, Notice};
use crate::{
    payload::PayloadCheckOutcome,
    profile::{Document, Kind},
    store::AccessUse,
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

// A point disclosure can establish prior exposure. It cannot alone authorize
// a review. Use the ordinary read here only to disqualify an earlier copy.
impl ReviewView<'_> {
    fn visible_at_cutoff(&self, id: Id) -> Result<Vec<u8>> {
        Ok(self.reader.resolve(id)?.0)
    }
}

fn outcome_exposed() -> Rejection {
    OutcomeExposed.reason("outcome evidence visible at the feature cutoff")
}

impl CutoffPayloads {
    pub(super) fn load(before: &ReviewView<'_>) -> Self {
        let mut index = Self::default();
        for id in before.snapshot.records() {
            if let Ok(doc) = before
                .reader
                .archive
                .read_with(id, |key| before.visible_at_cutoff(key))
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

    fn check_digest(&self, before: &ReviewView<'_>, digest: &str) -> Result<()> {
        let Some(candidates) = self.descriptors.get(digest) else {
            return Ok(());
        };
        for &id in candidates {
            let verified = before.read(id).and_then(|doc| {
                doc.materialize(u64::MAX, std::io::sink(), |id, n| before.chunk(id, n))
            });
            if verified.is_ok() {
                anyhow::bail!(outcome_exposed());
            }
        }
        anyhow::bail!(
            InputUnavailable.reason("equivalent outcome payload unavailable at the feature cutoff")
        )
    }

    /// Compact JSON already has its blob ID in the inventory. Only formatted
    /// representations need an additional lookup key for this cutoff.
    fn formatted_json_blobs(&self, before: &ReviewView<'_>) -> &JsonComparisons {
        self.formatted_json_blobs.get_or_init(|| {
            let blobs = before.snapshot.objects.iter().filter(|id| !id.is_record());
            JsonComparisons::scan(blobs.map(|&id| {
                let bytes = before.visible_at_cutoff(id)?;
                if !bytes.iter().any(u8::is_ascii_whitespace) {
                    return Ok(None);
                }
                Ok(json_comparison_id(bytes).filter(|key| *key != id))
            }))
        })
    }

    fn json_files(&self, before: &ReviewView<'_>) -> &JsonComparisons {
        self.json_files.get_or_init(|| {
            JsonComparisons::scan(self.json_descriptors.iter().map(|&id| {
                let mut bytes = Vec::new();
                let resolve = |key| before.visible_at_cutoff(key);
                before.reader.archive.read_with(id, resolve)?.materialize(
                    MAX_BYTES as u64,
                    &mut bytes,
                    |chunk, remaining| {
                        before
                            .reader
                            .resolve_chunk(chunk, remaining, AccessUse::Purpose("read"))
                            .map(|p| p.0)
                    },
                )?;
                Ok(json_comparison_id(bytes))
            }))
        })
    }

    fn check_json(&self, before: &ReviewView<'_>, bytes: Vec<u8>) -> Result<()> {
        let Some(value) = json_comparison_id(bytes) else {
            return Ok(());
        };
        // A known match takes precedence over gaps elsewhere in the inventory.
        ensure!(!before.snapshot.objects.contains(&value), outcome_exposed());
        let blobs = self.formatted_json_blobs(before);
        ensure!(!blobs.values.contains(&value), outcome_exposed());
        let files = self.json_files(before);
        ensure!(!files.values.contains(&value), outcome_exposed());
        ensure!(
            !blobs.incomplete && !files.incomplete,
            InputUnavailable.reason("incomplete JSON comparison at the feature cutoff")
        );
        Ok(())
    }

    fn check_descriptor(
        &self,
        before: &ReviewView<'_>,
        historical: &ReviewView<'_>,
        descriptor: &Document,
    ) -> Result<()> {
        let length: u64 = descriptor.field("length")?;
        let resolve = |chunk, remaining| historical.chunk(chunk, remaining);
        if length <= MAX_BYTES as u64 {
            // A payload that fits in a single archive object may also have been deposited raw.
            let mut bytes = Vec::new();
            descriptor.materialize(length, &mut bytes, resolve)?;
            ensure!(
                !before.snapshot.objects.contains(&Id::blob(&bytes)),
                outcome_exposed()
            );
            if descriptor.declares_json() {
                self.check_json(before, bytes)?;
            }
        } else {
            descriptor.materialize(length, std::io::sink(), resolve)?;
        }
        self.check_digest(before, &descriptor.field::<String>("sha256")?)
    }
}

pub(super) fn witnesses(
    review: &Reviewer<'_>,
    receipt: &Document,
    arguments: &[Id],
) -> Result<BTreeSet<Id>> {
    let Reviewer {
        before,
        request,
        trust,
        historical,
        cutoff_payloads,
        ..
    } = review;
    let Some(plan) = request.forecast_plan else {
        return Ok(BTreeSet::new());
    };
    let before = before
        .as_ref()
        .context(InvalidCase.reason("missing forecast cutoff"))?;
    let (_, historical, historical_inventory) =
        historical.as_ref().context("missing receipt inventory")?;
    let historical = ReviewView::new(before.reader.archive, historical);
    let mut witnesses = BTreeSet::new();

    let registered = before
        .read(plan)
        .ok()
        .filter(|d| d.kind == Kind::Plan)
        .context(
            InputUnavailable.reason("registered forecast plan unavailable at feature cutoff"),
        )?;
    // Only the precommitted plan can identify common inputs. An annotation
    // added to an outcome after the cutoff cannot exempt its payload.
    let baselines = registered
        .inputs
        .iter()
        .filter(|edge| edge.role == "baseline")
        .map(|edge| (edge.target, edge.qualifier.as_str()))
        .collect::<BTreeSet<_>>();
    for &(id, _) in &baselines {
        before.resolve(id).map_err(|e| InputUnavailable.reason(e))?;
    }
    let mut checked_outcomes = BTreeSet::new();
    for &id in arguments {
        let argument = historical.read(id)?;
        let witness_id = argument.one("release")?;
        let witness = historical.read(witness_id)?;
        let inputs = &historical_inventory.documents;
        let lookup = |id| inputs.get(&id);
        let mut outcomes = Vec::new();
        let mut measurements = Vec::new();
        MeasurementUse::visit_arguments(&argument, lookup, |arg| {
            // A delegated claim can omit coordinates, and an open warrant
            // can leave declared outcomes unused. Neither conceals them.
            let mut observed =
                if arg.argument_method() == Some(crate::evaluation::Method::Delegated) {
                    vec![]
                } else if arg.calibrated()
                    && let Some(roles) = arg
                        .one(crate::science::RULE_ROLE)
                        .ok()
                        .and_then(lookup)
                        .and_then(Document::observation_roles)
                {
                    let mut readings = roles.inputs(arg);
                    for id in roles.auxiliary(arg) {
                        // A signal without measurement coordinates still has
                        // to be concealed. It adds no event to the release.
                        if lookup(id).is_some_and(|doc| {
                            !doc.fields.contains_key("mode") && !doc.fields.contains_key("event")
                        }) {
                            outcomes.push(id);
                        } else {
                            readings.push((id, CoordinateInput::CalibratedReading));
                        }
                    }
                    readings
                } else {
                    MeasurementUse::coordinate_inputs(arg, lookup)
                };
            let kind = if arg.calibrated() {
                CoordinateInput::CalibratedReading
            } else {
                CoordinateInput::Reading
            };
            observed.extend(arg.outcome_inputs().map(|id| (id, kind)));
            observed.sort_unstable_by_key(|&(id, _)| id);
            observed.dedup();
            outcomes.extend(observed.iter().filter_map(|&(id, kind)| {
                matches!(
                    kind,
                    CoordinateInput::Reading | CoordinateInput::CalibratedReading
                )
                .then_some(id)
            }));
            measurements.extend(MeasurementUse::measurements(arg, observed, lookup));
        });
        if measurements.is_empty() {
            measurements.push(MeasurementUse::default());
        }
        ensure!(
            witness.kind == Kind::Occurrence
                && measurements
                    .iter()
                    .all(|m| m.matches_declared_coordinates(&witness))
                && witness.subject == receipt.subject
                && witness.scope == receipt.scope
                && argument.roles("plan").all(|declared| declared == plan)
                && witness.one("plan")? == plan
                && Some(witness.one("feature-cutoff")?) == request.feature_cutoff
                && witness.field::<bool>("concealed")?
                && witness.field::<u64>("sealed")? < witness.field::<u64>("released")?,
            ReleaseUnverified.reason("missing controlled pre-outcome cutoff")
        );
        let mut blocked = false;
        let signature = trust
            .signatures(&trust.inventory, witness_id, &witness.scope, "release")
            .filter(|id| historical.resolve(*id).is_ok())
            .find(|&signature| {
                let inactive = |inventory: &crate::evaluation::ReadInventory| {
                    inventory
                        .matching_notices(&[witness_id, signature])
                        .any(|(id, _)| {
                            let notice = Notice(&inventory.documents[&id]);
                            measurements.iter().any(|&m| {
                                notice.blocks_use(&witness.scope, m)
                                    && !matches!(
                                        inventory.notice_signature(id, trust.keys.get("notice"), m),
                                        Ok(None)
                                    )
                            })
                        })
                };
                if inactive(historical_inventory) {
                    return false;
                }
                if request.standing == ReviewStanding::Current && inactive(&trust.inventory) {
                    blocked = true;
                    return false;
                }
                true
            })
            .ok_or_else(|| {
                if blocked {
                    ReassessmentRequired.reason(
                        "controlled release warrant no longer applies at the review horizon",
                    )
                } else {
                    ReleaseUnverified.reason("no admitted release signature at the receipt horizon")
                }
            })?;
        ensure!(
            !outcomes.is_empty(),
            "argument has no declared outcome evidence"
        );
        while let Some(outcome) = outcomes.pop() {
            if !checked_outcomes.insert(outcome) {
                continue;
            }
            ensure!(
                !before.snapshot.objects.contains(&outcome),
                outcome_exposed()
            );
            ensure!(
                historical.snapshot.objects.contains(&outcome),
                InputUnavailable
                    .reason("declared outcome evidence unavailable at the receipt horizon")
            );
            if outcome.is_record() {
                let evidence = historical.read(outcome)?;
                if evidence.is_chunk_descriptor() {
                    cutoff_payloads.check_descriptor(before, &historical, &evidence)?;
                } else {
                    let measured = evidence.measures();
                    outcomes.extend(evidence.inputs.iter().filter_map(|edge| {
                        // Exempt only this registered use, never all paths to its ID.
                        let common = edge.role == "baseline"
                            && baselines.contains(&(edge.target, edge.qualifier.as_str()));
                        let profile = measured && edge.role == crate::profile::MEASUREMENT_PROFILE;
                        (!common && !profile).then_some(edge.target)
                    }));
                }
            } else {
                let bytes = historical.resolve(outcome)?;
                if !cutoff_payloads.descriptors.is_empty() {
                    cutoff_payloads.check_digest(before, &hex::encode(Sha256::digest(&bytes)))?;
                }
                cutoff_payloads.check_json(before, bytes)?;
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
