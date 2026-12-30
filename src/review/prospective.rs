use super::{
    Cutoff, RebuiltReceipt, Rejection, RejectionCode::*, ReviewStanding, ReviewView, Reviewer,
};
use crate::evaluation::correction::{CoordinateInput::*, MeasurementUse};
use crate::prelude::*;
use crate::{payload::PayloadCheckOutcome, store::AccessUse, wire::MAX_BYTES};
use sha2::{Digest, Sha256};
use std::cell::OnceCell;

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
    values: IdSet,
    incomplete: bool,
}

impl JsonComparisons {
    fn scan(keys: impl Iterator<Item = Result<Option<Id>>>) -> Self {
        let mut incomplete = false;
        let values = keys
            .filter_map(|item| match item {
                Ok(value) => value,
                Err(error) => {
                    // A structurally invalid descriptor cannot represent a file.
                    incomplete |= error.downcast_ref::<PayloadCheckOutcome>()
                        != Some(&PayloadCheckOutcome::InvalidDescriptor);
                    None
                }
            })
            .collect();
        Self { values, incomplete }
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

fn outcome_exposed() -> Rejection {
    OutcomeExposed.reason("outcome evidence visible at the committed cutoff")
}

// An ordinary read (including a point disclosure) can establish prior
// exposure. It cannot confer the independent grant needed for ReviewRead.
impl CutoffPayloads {
    fn load(before: &ReviewView<'_>) -> Self {
        let mut index = Self::default();
        for id in before.snapshot.records() {
            if let Ok(doc) = before.reader.read(id)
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
                doc.materialize(
                    u64::MAX,
                    std::io::sink(),
                    before.reader.chunk_reader(AccessUse::ReviewRead),
                )
            });
            if verified.is_ok() {
                bail!(outcome_exposed());
            }
        }
        bail!(
            InputUnavailable
                .reason("equivalent outcome payload unavailable at the committed cutoff")
        )
    }

    fn check_json(&self, before: &ReviewView<'_>, bytes: Vec<u8>) -> Result<()> {
        let Some(value) = json_comparison_id(bytes) else {
            return Ok(());
        };
        // A known match takes precedence over gaps elsewhere in the inventory.
        ensure!(!before.snapshot.objects.contains(&value), outcome_exposed());
        let blobs = self.formatted_json_blobs.get_or_init(|| {
            // Compact blobs are already indexed by their ordinary identities.
            let blobs = before.snapshot.objects.iter().filter(|id| !id.is_record());
            JsonComparisons::scan(blobs.map(|&id| {
                let (bytes, _) = before.reader.resolve(id)?;
                if !bytes.iter().any(u8::is_ascii_whitespace) {
                    return Ok(None);
                }
                Ok(json_comparison_id(bytes).filter(|key| *key != id))
            }))
        });
        ensure!(!blobs.values.contains(&value), outcome_exposed());
        let files = self.json_files.get_or_init(|| {
            JsonComparisons::scan(self.json_descriptors.iter().map(|&id| {
                let mut bytes = Vec::new();
                before.reader.read(id)?.materialize(
                    MAX_BYTES as u64,
                    &mut bytes,
                    before.reader.chunk_reader(AccessUse::Purpose("read")),
                )?;
                Ok(json_comparison_id(bytes))
            }))
        });
        ensure!(!files.values.contains(&value), outcome_exposed());
        ensure!(
            !blobs.incomplete && !files.incomplete,
            InputUnavailable.reason("incomplete JSON comparison at the committed cutoff")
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
        let resolve = historical.reader.chunk_reader(AccessUse::ReviewRead);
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

/// A definition can be public before its observation. Match the precise
/// metadata use on a replayed witness, never a set of exempt target IDs.
fn shared_context(
    cutoff: &Cutoff<'_>,
    plan: &Document,
    verified: &RebuiltReceipt,
    inputs: &Documents,
) -> Result<BTreeSet<(Id, &'static str, Id)>> {
    use crate::{evaluation::Method, science::CHECKER_ROLE};
    let mut metadata = BTreeSet::new();
    let common = plan.role_bindings("shared-context");
    let pins = &cutoff.pins;
    if common.is_empty()
        || !pins.contains_key(&("claim", ""))
        || !pins.contains_key(&(CHECKER_ROLE, ""))
    {
        return Ok(metadata);
    }
    let mut bind = |id, role, target| {
        if common.contains(&(target, role)) {
            metadata.insert((id, role, target));
        }
    };
    let replay = &verified.receipt;
    for proof in &replay.argument_evidence {
        let Some(arg) = inputs.get(&proof.argument) else {
            continue;
        };
        if arg.argument_method() != Some(Method::Custom) {
            continue;
        }
        let Some(calc) = proof
            .branches_in(replay)?
            .last()
            .and_then(|b| b.calculation())
        else {
            continue;
        };
        for mut id in arg.roles("witness") {
            if let Some(review) = inputs.get(&id).filter(|d| d.kind == Kind::Assessment) {
                bind(id, "claim", verified.query.target);
                bind(id, CHECKER_ROLE, arg.one(CHECKER_ROLE)?);
                id = review.one("source-input")?;
            }
            if let Some(d) = inputs.get(&id).filter(|d| d.kind == Kind::Occurrence) {
                for role in ["unit", "type"] {
                    if let Some(target) = d.unqualified(role)?
                        && calc.definitions.contains(&target)
                        && !calc.unadmitted_imports.contains(&target)
                    {
                        bind(id, role, target);
                    }
                }
            }
        }
    }
    Ok(metadata)
}

pub(super) fn witnesses(
    review: &Reviewer<'_>,
    receipt: &Document,
    verified: &RebuiltReceipt,
) -> Result<IdSet> {
    let Some((cutoff, plan)) = review.release() else {
        return Ok(BTreeSet::new());
    };
    let before = &cutoff.view;
    let trust = &review.trust;
    let (_, historical, historical_inventory) = review
        .historical
        .as_ref()
        .context("missing receipt inventory")?;
    let historical = ReviewView::new(before.reader.archive, historical);
    let mut witnesses = BTreeSet::new();

    let registered = before
        .read(plan)
        .ok()
        .filter(|d| d.kind == Kind::Plan)
        .context(InputUnavailable.reason("registered plan unavailable at cutoff"))?;
    // Only the precommitted plan can identify common inputs. An annotation
    // added to an outcome after the cutoff cannot exempt its payload.
    let baselines = registered.role_bindings("baseline");
    let inputs = &historical_inventory.documents;
    let metadata = shared_context(cutoff, &registered, verified, inputs)?;
    let mut checked_outcomes = BTreeSet::new();
    for &id in verified.query.arguments.iter() {
        let argument = historical.read(id)?;
        let witness_id = argument.one("release")?;
        let witness = historical.read(witness_id)?;
        // An incomplete cache cannot prove concealment. Require every record
        // reached by delegation or by selection of a method's observations.
        let incomplete = std::cell::Cell::new(false);
        let lookup = |id: Id| {
            let item = inputs.get(&id);
            if item.is_none() && id.is_record() {
                incomplete.set(true);
            }
            item
        };
        let mut outcomes = Vec::new();
        let mut measurements = Vec::new();
        for arg in MeasurementUse::arguments(&argument, lookup) {
            let arg = arg.context(InputUnavailable.reason("incomplete delegated evidence"))?;
            // A delegated claim can omit coordinates, and an open warrant
            // can leave declared outcomes unused. Neither conceals them.
            let mut observed = if arg.argument_method()
                == Some(crate::evaluation::Method::Delegated)
            {
                vec![]
            } else if arg.calibrated()
                && let Ok(rule) = arg.one(crate::science::RULE_ROLE)
                && let Some(roles) = lookup(rule).and_then(Document::observation_roles)
            {
                let mut readings = roles.inputs(arg);
                let admitted = trust.policy.links_to(crate::science::ADMISSION_ROLE, rule);
                for edge in arg.inputs.iter().filter(|e| roles.auxiliary(&e.role)) {
                    let id = edge.target;
                    if lookup(id).is_some_and(|doc| {
                        (admitted && roles.signal(&edge.role, doc))
                            || !doc.fields.contains_key("mode") && !doc.fields.contains_key("event")
                    }) {
                        outcomes.push(id);
                    } else {
                        readings.push((id, CalibratedReading));
                    }
                }
                readings
            } else {
                MeasurementUse::coordinate_inputs(arg, lookup)
            };
            let kind = if arg.calibrated() {
                CalibratedReading
            } else {
                Reading
            };
            let outcome = arg.outcome_test();
            observed.extend(arg.inputs.iter().filter_map(|edge| {
                (cutoff.terms.concealed_roles.contains(&edge.role) || outcome(edge))
                    .then_some((edge.target, kind))
            }));
            observed.sort_unstable_by_key(|&(id, _)| id);
            observed.dedup();
            outcomes.extend(observed.iter().filter_map(|&(id, kind)| {
                matches!(kind, Reading | CalibratedReading).then_some(id)
            }));
            measurements.extend(MeasurementUse::measurements(arg, observed, lookup));
        }
        ensure!(
            !incomplete.get(),
            InputUnavailable.reason("incomplete release evidence at the receipt horizon")
        );
        if measurements.is_empty() {
            measurements.push(MeasurementUse::default());
        }
        ensure!(
            measurements
                .iter()
                .all(|m| m.matches_declared_coordinates(&witness))
                && witness.same_context(receipt)
                && argument.roles("plan").all(|declared| declared == plan)
                && witness.one("feature-cutoff")? == cutoff.terms.cutoff
                && witness.released(plan)?,
            ReleaseUnverified.reason("missing controlled pre-outcome cutoff")
        );
        let mut blocked = false;
        let signature = trust
            .signatures(witness_id, &witness.scope, "release")
            .filter(|id| historical.resolve(*id).is_ok())
            .find(|&signature| {
                let inactive = |inventory: &crate::evaluation::ReadInventory| {
                    inventory
                        .matching_notices(&[witness_id, signature])
                        .any(|(id, _, _)| {
                            measurements
                                .iter()
                                .any(|&m| trust.blocks(inventory, id, Some(&witness.scope), m))
                        })
                };
                if inactive(historical_inventory) {
                    return false;
                }
                if review.request.standing == ReviewStanding::Current && inactive(&trust.inventory)
                {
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
        let cutoff_payloads = cutoff.payloads.get_or_init(|| CutoffPayloads::load(before));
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
                        let baseline = edge.role == "baseline"
                            && baselines.contains(&(edge.target, edge.qualifier.as_str()));
                        let profile = measured && edge.role == crate::profile::MEASUREMENT_PROFILE;
                        let role = edge.role.as_str();
                        let registered = edge.qualifier.is_empty()
                            && metadata.contains(&(outcome, role, edge.target));
                        (!baseline && !profile && !registered).then_some(edge.target)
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
