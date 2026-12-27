//! Provenance of the arguments behind a verified receipt.
use crate::{
    evaluation::Method,
    profile::{Document, Kind, RESEARCH_POLICY, verify_attestation},
    store::{Archive, InventoryBudgetExceeded, InventoryReader, ReadBudget, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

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

pub(super) fn declared_arguments(
    mut read: impl FnMut(Id) -> Result<Document>,
    receipt: &Document,
    origin: &str,
) -> Result<BTreeSet<Id>> {
    ensure!(
        ["observed", "simulated", "synthetic", "inferred"].contains(&origin),
        "unknown case origin"
    );
    let claim = receipt.one("claim")?;
    let mut pending: Vec<_> = origin_arguments(receipt, claim)?.into_iter().collect();
    let mut visited = BTreeSet::new();
    let mut receipts = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !visited.insert(id) {
            continue;
        }
        let argument = read(id)?;
        ensure!(
            argument.kind == Kind::Argument
                && argument.subject == receipt.subject
                && argument.scope == receipt.scope
                && argument.one("claim")? == claim
                && argument.field::<String>("origin")? == origin,
            "requested origin differs from the argument's declared origin"
        );
        if argument.argument_method() != Some(Method::Delegated) {
            continue;
        }
        let original = argument.one("receipt")?;
        if !receipts.insert(original) {
            continue;
        }
        let prior = read(original)?;
        ensure!(
            prior.kind == Kind::Assessment
                && prior.subject == receipt.subject
                && prior.scope == receipt.scope
                && prior.one("claim")? == claim,
            "delegated origin belongs to a different claim"
        );
        ensure!(
            prior
                .fields
                .get("origin")
                .is_none_or(|value| value.as_str() == Some(origin)),
            "requested origin differs from the signed assessment's declared origin"
        );
        pending.extend(origin_arguments(&prior, claim)?);
    }
    ensure!(!visited.is_empty(), "no attestable argument origin");
    Ok(visited)
}

/// A complete index supplies candidates lazily. Without one, collect attestations
/// and notices in one bounded scan so a later withdrawal cannot be missed.
struct OriginLookup<'a, 'db> {
    view: &'a InventoryReader<'db>,
    index: Option<crate::store::BacklinkIndex>,
    scanned: BTreeMap<Id, Document>,
    backlinks: BTreeMap<Id, BTreeSet<Id>>,
}

impl OriginLookup<'_, '_> {
    fn candidates(&self, targets: &BTreeSet<Id>) -> Box<dyn Iterator<Item = Result<Id>> + '_> {
        match &self.index {
            Some(index) => Box::new(index.ordered_candidates(self.view, targets)),
            None => {
                let candidates = targets
                    .iter()
                    .filter_map(|target| self.backlinks.get(target))
                    .flatten()
                    .copied()
                    .collect::<BTreeSet<_>>();
                Box::new(candidates.into_iter().map(Ok))
            }
        }
    }

    fn read_candidate(
        &self,
        id: Id,
        steps: &mut usize,
        budget: &mut ReadBudget,
    ) -> Result<Option<Document>> {
        if self.index.is_none() {
            return Ok(self.scanned.get(&id).cloned());
        }
        read_candidate(self.view, id, steps, budget)
    }

    fn challenged(
        &self,
        witness: Id,
        argument: Id,
        scope: &str,
        keys: &BTreeSet<crate::profile::PublicKey>,
        steps: &mut usize,
        budget: &mut ReadBudget,
    ) -> Result<bool> {
        use crate::evaluation::correction::Notice;
        for id in self.candidates(&[witness].into()) {
            let id = id?;
            let Some(doc) = self.read_candidate(id, steps, budget)? else {
                continue;
            };
            if doc.kind != Kind::Notice
                || !Notice(&doc).in_scope(scope)
                || !matches!(
                    Notice(&doc).action(),
                    Some("withdraw" | "replace" | "challenge")
                )
                || !doc.roles("target").any(|target| target == witness)
            {
                continue;
            }
            if Notice(&doc).action() == Some("withdraw")
                && (doc.fields.contains_key("mode") || doc.fields.contains_key("interval"))
            {
                use crate::evaluation::correction::MeasurementUse;
                let argument = read_candidate(self.view, argument, steps, budget)?
                    .context("missing origin argument")?;
                let mut inputs = BTreeMap::new();
                for (id, _) in MeasurementUse::coordinate_inputs(&argument) {
                    if let Some(input) = read_candidate(self.view, id, steps, budget)? {
                        inputs.insert(id, input);
                    }
                }
                let measurement = MeasurementUse::for_argument(&argument, |id| inputs.get(&id))
                    .unwrap_or_default();
                if Notice(&doc).excludes_current_withdrawal(scope, measurement) {
                    continue;
                }
            }
            for signer in self.candidates(&[id].into()) {
                if self
                    .read_candidate(signer?, steps, budget)?
                    .is_some_and(|sig| {
                        verify_attestation(&sig, id, scope, "notice", RESEARCH_POLICY, keys).is_ok()
                    })
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

fn read_candidate(
    view: &InventoryReader<'_>,
    id: Id,
    steps: &mut usize,
    budget: &mut ReadBudget,
) -> Result<Option<Document>> {
    *steps = steps
        .checked_sub(1)
        .context("origin candidate budget exhausted")?;
    match view.read_bounded(id, budget) {
        Ok(doc) => Ok(Some(doc)),
        Err(error) if error.is::<InventoryBudgetExceeded>() => Err(error),
        Err(_) => Ok(None),
    }
}

/// Find the first surviving admitted witness in record ID order for each origin.
pub(super) fn attestations(
    store: &Archive,
    head: &Snapshot,
    receipt: &Document,
    origin: &str,
    budget: &mut ReadBudget,
    mut steps: usize,
) -> Result<BTreeSet<Id>> {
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
    let mut remaining = declared_arguments(read, receipt, origin)?;

    let index = store
        .backlink_index(head.id()?)?
        .filter(|index| index.complete);
    let mut lookup = OriginLookup {
        view: &view,
        index,
        scanned: Default::default(),
        backlinks: Default::default(),
    };
    let scan_until_witnesses = lookup.index.is_none() && notice_keys.is_none();
    if lookup.index.is_none() && !scan_until_witnesses {
        for id in head.records() {
            if let Some(doc) = read_candidate(&view, id, &mut steps, budget)?
                && matches!(doc.kind, Kind::Attestation | Kind::Notice)
            {
                for edge in &doc.inputs {
                    if matches!(edge.role.as_str(), "target" | "signed-original") {
                        lookup.backlinks.entry(edge.target).or_default().insert(id);
                    }
                }
                lookup.scanned.insert(id, doc);
            }
        }
    }
    let candidates: Box<dyn Iterator<Item = Result<Id>>> = if scan_until_witnesses {
        Box::new(head.records().map(Ok))
    } else {
        lookup.candidates(&remaining)
    };
    let mut witnesses = BTreeSet::new();
    for id in candidates {
        let id = id?;
        let document = if scan_until_witnesses {
            read_candidate(&view, id, &mut steps, budget)?
        } else {
            lookup.read_candidate(id, &mut steps, budget)?
        };
        let Some(document) = document else {
            continue;
        };
        if document.kind != Kind::Attestation {
            continue;
        }
        let Ok(target) = document.one("signed-original") else {
            continue;
        };
        if remaining.contains(&target)
            && verify_attestation(
                &document,
                target,
                &receipt.scope,
                "data-origin",
                RESEARCH_POLICY,
                admitted,
            )
            .is_ok()
        {
            if let Some(notice_keys) = notice_keys
                && lookup.challenged(id, target, &receipt.scope, notice_keys, &mut steps, budget)?
            {
                continue;
            }
            witnesses.insert(id);
            remaining.remove(&target);
            if remaining.is_empty() {
                return Ok(witnesses);
            }
        }
    }
    anyhow::bail!("missing bound, admitted data-origin attestation")
}
