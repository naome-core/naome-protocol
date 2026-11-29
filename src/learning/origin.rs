//! Provenance of the arguments behind a verified label.
use crate::{
    profile::{Document, Kind, RESEARCH_POLICY, verify_attestation},
    store::{Archive, InventoryBudgetExceeded, InventoryReadBudget, InventoryReader, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;

fn origin_arguments(receipt: &Document, claim: Id) -> Result<BTreeSet<Id>> {
    let arguments: BTreeSet<_> = receipt.roles("argument").collect();
    if receipt.fields.contains_key("original_query") {
        let query: crate::evaluation::Query = receipt.field("original_query")?;
        ensure!(
            query.target == claim && arguments == query.arguments.into_iter().collect(),
            "origin evidence differs from the recorded query"
        );
    }
    if let Some(transcript) = receipt.fields.get("original_transcript") {
        ensure!(
            !arguments.is_empty(),
            "origin evidence lacks the original arguments"
        );
        if let Some(entries) = transcript.get("argument_evidence") {
            let entries = entries
                .as_array()
                .context("invalid receipt argument evidence")?;
            let recorded = entries
                .iter()
                .map(|entry| Id::deserialize(&entry["argument"]))
                .collect::<Result<BTreeSet<_>, _>>()?;
            ensure!(
                recorded.is_empty() || arguments == recorded,
                "origin evidence differs from the recorded assessment"
            );
        }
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
        "unknown example origin"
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
        if argument.fields.get("method").and_then(Value::as_str) != Some("delegated") {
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

/// Find the first admitted attestation in record-ID order for each declared origin.
/// A complete reverse index narrows the candidates. Other inventories share the same
/// bounded reader and stop as soon as every required signature has been found.
pub(super) fn attestations(
    store: &Archive,
    head: &Snapshot,
    receipt: &Document,
    origin: &str,
    budget: &mut InventoryReadBudget,
    mut steps: usize,
) -> Result<BTreeSet<Id>> {
    let mut view = InventoryReader::materialized(store, head);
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
    let mut remaining = declared_arguments(read, receipt, origin)?;

    let indexed = if let Some(index) = store
        .backlink_index(head.id()?)?
        .filter(|index| index.complete)
    {
        let mut candidates = BTreeSet::new();
        let mut left = steps;
        for &target in &remaining {
            let found = index.candidates(&mut view, target, left + 1)?;
            left = left
                .checked_sub(found.len())
                .context("origin candidate budget exhausted")?;
            candidates.extend(found);
        }
        Some(candidates)
    } else {
        None
    };
    let candidates: Box<dyn Iterator<Item = Id>> = match indexed {
        Some(ids) => Box::new(ids.into_iter()),
        None => Box::new(head.records()),
    };
    let mut witnesses = BTreeSet::new();
    for (position, id) in candidates.enumerate() {
        ensure!(position < steps, "origin candidate budget exhausted");
        let document = match view.read_bounded(id, budget) {
            Ok(doc) => doc,
            Err(error) if error.is::<InventoryBudgetExceeded>() => return Err(error),
            Err(_) => continue,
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
            witnesses.insert(id);
            remaining.remove(&target);
            if remaining.is_empty() {
                return Ok(witnesses);
            }
        }
    }
    anyhow::bail!("missing bound, admitted data-origin attestation")
}
