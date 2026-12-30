//! Provenance of the arguments behind a verified receipt.
use super::{OriginExpectation, ReviewView};
use crate::prelude::*;
use crate::{
    evaluation::{
        Method, RebuiltReceipt,
        correction::{Challenge, Notice, Survival, survives},
        usage::MeasurementUse,
    },
    store::{BacklinkIndex, InventoryBudgetExceeded, ReadBudget},
};
use std::borrow::Cow;

fn origin_arguments(receipt: &Document, claim: Id) -> Result<IdSet> {
    let arguments: BTreeSet<_> = receipt.roles("argument").collect();
    if receipt.fields.contains_key("original_query") {
        let query: crate::evaluation::Query = receipt.field("original_query")?;
        ensure!(
            query.target == claim && arguments == query.arguments.iter().copied().collect(),
            "origin evidence differs from the recorded query"
        );
    }
    if let Some(transcript) = receipt.fields.get("original_transcript") {
        ensure!(
            !arguments.is_empty(),
            "origin evidence lacks the original arguments"
        );
        let entries = transcript["argument_evidence"]
            .as_array()
            .context("invalid receipt argument evidence")?;
        let recorded = entries
            .iter()
            .map(|entry| Id::deserialize(&entry["argument"]))
            .collect::<Result<BTreeSet<_>, _>>()?;
        ensure!(
            arguments == recorded
                || (recorded.is_empty() && transcript["horizon_complete"] == false),
            "origin evidence differs from the recorded assessment"
        );
    }
    Ok(arguments)
}

#[derive(Clone, Default)]
pub(super) struct Verified {
    pub arguments: BTreeMap<Id, String>,
    pub witnesses: IdSet,
}

pub(super) fn declared_arguments(
    mut read: impl FnMut(Id) -> Result<Document>,
    receipt: &Document,
    expected: &OriginExpectation,
) -> Result<BTreeMap<Id, String>> {
    let claim = receipt.one("claim")?;
    let mut receipts = BTreeMap::new();
    let mut arguments = BTreeMap::new();
    crate::store::reachable(origin_arguments(receipt, claim)?, |id, pending| {
        let argument = read(id)?;
        let label = argument.field::<&str>("origin")?;
        ensure!(
            argument.kind == Kind::Argument
                && argument.same_context(receipt)
                && argument.one("claim")? == claim
                && crate::science::label(label),
            "invalid argument or declared origin"
        );
        arguments.insert(id, label.to_owned());
        if argument.argument_method() != Some(Method::Delegated) {
            return Ok(());
        }
        let original = argument.one("receipt")?;
        if let std::collections::btree_map::Entry::Vacant(slot) = receipts.entry(original) {
            let prior = read(original)?;
            ensure!(
                prior.kind == Kind::Assessment
                    && prior.same_context(receipt)
                    && prior.one("claim")? == claim,
                "delegated origin belongs to a different claim"
            );
            pending.extend(origin_arguments(&prior, claim)?);
            slot.insert(prior.optional_field::<String>("origin")?);
        }
        ensure!(
            receipts[&original]
                .as_deref()
                .is_none_or(|value| value == label),
            "delegation differs from the signed assessment's declared origin"
        );
        Ok(())
    })?;
    ensure!(!arguments.is_empty(), "no attestable argument origin");
    ensure!(
        match expected {
            OriginExpectation::Declared => true,
            OriginExpectation::Uniform(label) => arguments.values().all(|v| v == label),
            OriginExpectation::PerArgument(pins) => pins == &arguments,
        },
        "requested origin differs from the argument's declared origin"
    );
    Ok(arguments)
}

/// Only scoped withdrawals require coordinates. These are fresh metered
/// reads even when an observation was also seen during candidate discovery.
fn challenge(
    id: Id,
    notice: Notice<'_>,
    argument: Id,
    read: impl Fn(Id) -> Result<Option<Document>>,
) -> Result<Option<Challenge>> {
    let fields = &notice.0.fields;
    if notice.action() != Some("withdraw")
        || !(fields.contains_key("mode") || fields.contains_key("interval"))
    {
        return Ok(notice.signature_challenge(id, MeasurementUse::default()));
    }
    let argument = read(argument)?.context("missing origin argument")?;
    let mut inputs = BTreeMap::new();
    // A missing binding cannot exclude a withdrawal. Budget errors still stop the search.
    let failure = std::cell::Cell::new(None);
    let observations = MeasurementUse::coordinate_inputs(Cow::Borrowed(&argument), |id| {
        read(id)
            .unwrap_or_else(|e| {
                failure.set(Some(e));
                None
            })
            .map(Cow::Owned)
    })
    .unwrap_or_default();
    if let Some(e) = failure.into_inner() {
        return Err(e);
    }
    for &(id, _) in &observations {
        if let Some(input) = read(id)? {
            inputs.insert(id, input);
        }
    }
    let measurement = MeasurementUse::for_inputs(&argument, observations, |id| inputs.get(&id))
        .unwrap_or_default();
    Ok(notice.signature_challenge(id, measurement))
}

/// Find the first surviving admitted witness in record ID order for each origin.
pub(super) fn attestations(
    ReviewView {
        reader: view,
        snapshot: head,
    }: &ReviewView<'_>,
    receipt: &Document,
    origin: &OriginExpectation,
    verified: &RebuiltReceipt,
) -> Result<Verified> {
    let budget = &mut ReadBudget::new(verified.bytes_left);
    let mut steps = verified.query.budget;
    let mut required = |id| {
        steps = steps
            .checked_sub(1)
            .context("origin record budget exhausted")?;
        view.read_bounded(id, budget)
    };
    let policy = required(receipt.one("policy")?)?;
    let keys = super::policy_keys(&policy)?;
    let admitted = keys
        .get("data-origin")
        .context("no admitted data-origin keys")?;
    let notice_keys = keys.get("notice").filter(|keys| !keys.is_empty());
    let arguments = declared_arguments(required, receipt, origin)?;
    let mut remaining = arguments.keys().copied().collect();

    // Nested witness searches share the remaining allowance, not a cursor.
    let remaining_budget = std::cell::RefCell::new((steps, budget));
    let read = |id| {
        let (steps, bytes) = &mut *remaining_budget.borrow_mut();
        *steps = steps
            .checked_sub(1)
            .context("origin candidate budget exhausted")?;
        match view.read_bounded(id, bytes) {
            Ok(doc) => Ok(Some(doc)),
            Err(error) if error.is::<InventoryBudgetExceeded>() => Err(error),
            Err(_) => Ok(None),
        }
    };
    // Only an unindexed horizon with notice keys needs a complete scan
    // before selection. Coordinate reads always spend their own allowance.
    let index = view.backlink_index()?.filter(|i| i.complete);
    let scan = index.is_none() && notice_keys.is_some();
    let mut documents = BTreeMap::new();
    if scan {
        for id in head.records() {
            if let Some(doc) = read(id)?
                && matches!(doc.kind, Kind::Attestation | Kind::Notice)
            {
                documents.insert(id, doc);
            }
        }
    }
    let links = BacklinkIndex::from_documents(&documents, |_, edge| {
        matches!(edge.role.as_str(), "target" | "signed-original")
    });
    let candidates = |targets: &IdSet| {
        let ids: Box<dyn Iterator<Item = Result<Id>>> = if let Some(index) = &index {
            Box::new(index.ordered_candidates(view, targets))
        } else if scan {
            let hits = targets
                .iter()
                .filter_map(|id| links.get(id))
                .flatten()
                .copied()
                .collect::<BTreeSet<_>>();
            Box::new(hits.into_iter().map(Ok))
        } else {
            Box::new(head.records().map(Ok))
        };
        ids.filter_map(|item| {
            item.and_then(|id| {
                if scan {
                    Ok(Some((id, Cow::Borrowed(&documents[&id]))))
                } else {
                    Ok(read(id)?.map(|doc| (id, Cow::Owned(doc))))
                }
            })
            .transpose()
        })
    };
    let scope = receipt.scope.as_str();
    let intact = |witness, argument| -> Result<bool> {
        let Some(keys) = notice_keys else {
            return Ok(true);
        };
        let state = survives::<anyhow::Error>(witness, |target| {
            let mut blockers = Vec::new();
            for entry in candidates(&[target].into()) {
                let (id, doc) = entry?;
                let notice = Notice(&doc);
                if doc.kind == Kind::Notice
                    && notice.in_scope(scope)
                    && doc.links_to("target", target)
                    && let Some(effect) = challenge(id, notice, argument, read)?
                {
                    for signature in candidates(&[id].into()) {
                        let (signer, sig) = signature?;
                        if sig.attested_by(id, scope, "notice", Some(keys)).is_ok() {
                            blockers.push((signer, effect));
                        }
                    }
                }
            }
            Ok(blockers)
        })?;
        Ok(matches!(state, Survival::Intact))
    };
    let mut witnesses = BTreeSet::new();
    for entry in candidates(&remaining) {
        let (id, document) = entry?;
        if let Ok(target) = document.one("signed-original")
            && remaining.contains(&target)
            && document
                .attested_by(target, scope, "data-origin", Some(admitted))
                .is_ok()
            && intact(id, target)?
        {
            witnesses.insert(id);
            remaining.remove(&target);
            if remaining.is_empty() {
                return Ok(Verified {
                    arguments,
                    witnesses,
                });
            }
        }
    }
    bail!("missing bound, admitted data-origin attestation")
}
