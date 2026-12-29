//! Provenance of the arguments behind a verified receipt.
use super::OriginExpectation;
use crate::{
    evaluation::{
        Method,
        correction::{MeasurementUse, Notice},
    },
    profile::{Document, Kind},
    store::{Archive, InventoryBudgetExceeded, InventoryReader, ReadBudget, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

fn origin_arguments(receipt: &Document, claim: Id) -> Result<BTreeSet<Id>> {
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
    pub witnesses: BTreeSet<Id>,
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
            slot.insert(
                prior
                    .fields
                    .get("origin")
                    .map(String::deserialize)
                    .transpose()?,
            );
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

/// All discovery paths supply candidates in record ID order. Only an
/// unindexed horizon with notice keys needs a complete scan before selection.
enum OriginLookup<'a> {
    Indexed(crate::store::BacklinkIndex),
    Direct(&'a Snapshot),
    Scanned {
        links: BTreeMap<Id, BTreeSet<Id>>,
        documents: BTreeMap<Id, Document>,
    },
}

impl OriginLookup<'_> {
    fn candidates<'a>(
        &'a self,
        view: &'a InventoryReader<'_>,
        targets: &BTreeSet<Id>,
    ) -> Box<dyn Iterator<Item = Result<Id>> + 'a> {
        match self {
            Self::Indexed(index) => Box::new(index.ordered_candidates(view, targets)),
            Self::Direct(head) => Box::new(head.records().map(Ok)),
            Self::Scanned { links, .. } => {
                let hits = targets
                    .iter()
                    .filter_map(|id| links.get(id))
                    .flatten()
                    .copied()
                    .collect::<BTreeSet<_>>();
                Box::new(hits.into_iter().map(Ok))
            }
        }
    }

    fn candidate(
        &self,
        id: Id,
        read: &mut impl FnMut(Id) -> Result<Option<Document>>,
    ) -> Result<Option<Cow<'_, Document>>> {
        match self {
            Self::Scanned { documents, .. } => Ok(documents.get(&id).map(Cow::Borrowed)),
            _ => Ok(read(id)?.map(Cow::Owned)),
        }
    }

    fn challenged(
        &self,
        witness: Id,
        argument: Id,
        scope: &str,
        keys: &BTreeSet<crate::profile::PublicKey>,
        view: &InventoryReader<'_>,
        read: &mut impl FnMut(Id) -> Result<Option<Document>>,
    ) -> Result<bool> {
        let intact =
            crate::evaluation::correction::survives::<anyhow::Error>(witness, |witness| {
                let mut blockers = Vec::new();
                for id in self.candidates(view, &[witness].into()) {
                    let id = id?;
                    let Some(doc) = self.candidate(id, read)? else {
                        continue;
                    };
                    let notice = Notice(&doc);
                    if doc.kind != Kind::Notice
                        || !notice.in_scope(scope)
                        || !doc.links_to("target", witness)
                    {
                        continue;
                    }
                    let challenge = if notice.action() == Some("withdraw")
                        && (doc.fields.contains_key("mode") || doc.fields.contains_key("interval"))
                    {
                        // Coordinate reads are separately charged even in the scanned view.
                        let argument = read(argument)?.context("missing origin argument")?;
                        let mut inputs = BTreeMap::new();
                        let observations = MeasurementUse::resolve_inputs(&argument, &mut *read)?;
                        for &(id, _) in &observations {
                            if let Some(input) = read(id)? {
                                inputs.insert(id, input);
                            }
                        }
                        let measurement =
                            MeasurementUse::for_inputs(&argument, observations, |id| {
                                inputs.get(&id)
                            })
                            .unwrap_or_default();
                        notice.signature_challenge(id, measurement)
                    } else {
                        notice.signature_challenge(id, MeasurementUse::default())
                    };
                    let Some(effect) = challenge else {
                        continue;
                    };
                    for signer in self.candidates(view, &[id].into()) {
                        let signer = signer?;
                        if self.candidate(signer, read)?.is_some_and(|sig| {
                            sig.attested_by(id, scope, "notice", Some(keys)).is_ok()
                        }) {
                            blockers.push((signer, effect));
                        }
                    }
                }
                Ok(blockers)
            })?;
        Ok(!matches!(
            intact,
            crate::evaluation::correction::Survival::Intact
        ))
    }
}

/// Find the first surviving admitted witness in record ID order for each origin.
pub(super) fn attestations(
    store: &Archive,
    head: &Snapshot,
    receipt: &Document,
    origin: &OriginExpectation,
    budget: &mut ReadBudget,
    mut steps: usize,
) -> Result<Verified> {
    let view = InventoryReader::materialized(store, head);
    let mut read = |id| {
        steps = steps
            .checked_sub(1)
            .context("origin record budget exhausted")?;
        view.read_bounded(id, budget)
    };
    let policy = read(receipt.one("policy")?)?;
    let keys = super::policy_keys(&policy)?;
    let admitted = keys
        .get("data-origin")
        .context("no admitted data-origin keys")?;
    let notice_keys = keys.get("notice").filter(|keys| !keys.is_empty());
    let arguments = declared_arguments(read, receipt, origin)?;
    let mut remaining = arguments.keys().copied().collect();

    let mut read = |id| {
        steps = steps
            .checked_sub(1)
            .context("origin candidate budget exhausted")?;
        match view.read_bounded(id, budget) {
            Ok(doc) => Ok(Some(doc)),
            Err(error) if error.is::<InventoryBudgetExceeded>() => Err(error),
            Err(_) => Ok(None),
        }
    };
    let lookup = match store
        .backlink_index(head.id()?)?
        .filter(|index| index.complete)
    {
        Some(index) => OriginLookup::Indexed(index),
        None if notice_keys.is_none() => OriginLookup::Direct(head),
        None => {
            let mut documents = BTreeMap::new();
            let mut links = BTreeMap::<Id, BTreeSet<Id>>::new();
            for id in head.records() {
                if let Some(doc) = read(id)?
                    && matches!(doc.kind, Kind::Attestation | Kind::Notice)
                {
                    for edge in &doc.inputs {
                        if matches!(edge.role.as_str(), "target" | "signed-original") {
                            links.entry(edge.target).or_default().insert(id);
                        }
                    }
                    documents.insert(id, doc);
                }
            }
            OriginLookup::Scanned { links, documents }
        }
    };
    let mut witnesses = BTreeSet::new();
    for id in lookup.candidates(&view, &remaining) {
        let id = id?;
        let Some(document) = lookup.candidate(id, &mut read)? else {
            continue;
        };
        if document.kind != Kind::Attestation {
            continue;
        }
        let Ok(target) = document.one("signed-original") else {
            continue;
        };
        if remaining.contains(&target)
            && document
                .attested_by(target, &receipt.scope, "data-origin", Some(admitted))
                .is_ok()
        {
            if let Some(notice_keys) = notice_keys
                && lookup.challenged(id, target, &receipt.scope, notice_keys, &view, &mut read)?
            {
                continue;
            }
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
    anyhow::bail!("missing bound, admitted data-origin attestation")
}
