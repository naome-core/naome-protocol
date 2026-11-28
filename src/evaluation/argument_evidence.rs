//! The part of a receipt attributable to one submitted argument.
use super::{EvaluationContext, Receipt, Standing, WarrantReview};
use crate::{
    profile::{Document, Kind},
    store::Snapshot,
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WarrantBasis {
    Computed,
    Reviewed,
    Attested,
    Delegated,
}

use WarrantBasis::{Attested, Computed, Delegated, Reviewed};

const METHODS: &[(&str, WarrantBasis)] = &[
    ("simultaneous-bounds", Computed),
    ("certified-hull", Attested),
    ("signed-tests", Attested),
    (super::reviewed_warrant::METHOD, Reviewed),
    ("typed-outcome", Attested),
    ("delegated", Delegated),
    ("recorded-difference", Computed),
    ("least-zero", Computed),
    ("domain-inclusion", Computed),
    ("source-independence", Computed),
    ("sample-description", Computed),
    ("survey-identification", Computed),
    ("unit-grid-map", Computed),
];

#[cfg(feature = "cli")]
pub(crate) fn argument_methods() -> impl Iterator<Item = &'static str> {
    METHODS.iter().map(|&(method, _)| method)
}

/// Read the citing record at the pinned head to recover the exact edge and its locator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SourceUse {
    pub record: Id,
    pub source: Id,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ArgumentEvidence {
    pub argument: Id,
    pub method: Option<String>,
    pub basis: Option<WarrantBasis>,
    pub source_required: bool,
    pub sources: BTreeSet<SourceUse>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub uncited_required_tests: BTreeSet<String>,
    pub result: Option<Standing>,
    /// Half-open ranges into the receipt's ordered checks and branches.
    pub checks: Range<usize>,
    pub branches: Range<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reviews: Vec<WarrantReview>,
}

impl ArgumentEvidence {
    pub(super) fn new(
        argument: Id,
        document: Option<&Document>,
        required: bool,
        receipt: &Receipt,
    ) -> Self {
        let method = document.and_then(|d| d.fields.get("method")?.as_str());
        let basis = METHODS
            .iter()
            .find(|(name, _)| Some(*name) == method)
            .map(|&(_, basis)| basis);
        Self {
            argument,
            method: method.map(str::to_owned),
            basis,
            source_required: required,
            sources: BTreeSet::new(),
            uncited_required_tests: BTreeSet::new(),
            result: None,
            checks: receipt.checks.len()..receipt.checks.len(),
            branches: receipt.branches.len()..receipt.branches.len(),
            reviews: Vec::new(),
        }
    }

    pub(super) fn cite(&mut self, record: Id, source: Id) {
        self.sources.insert(SourceUse { record, source });
    }

    /// Only the signer can bind citations to a signed judgement.
    pub(super) fn signed_sources(
        &mut self,
        record: Id,
        document: &Document,
        view: &EvaluationContext<'_, '_>,
    ) -> bool {
        let mut context: BTreeSet<_> = document
            .inputs
            .iter()
            .filter(|edge| {
                matches!(
                    edge.role.as_str(),
                    "claim" | "policy" | "snapshot" | "warrant-profile"
                )
            })
            .map(|edge| edge.target)
            .collect();
        context.extend([view.policy_id, self.argument]);
        let mut cited = false;
        for source in document
            .roles("source-input")
            .filter(|id| !view.aliases.intersects(*id, &context))
        {
            self.cite(record, source);
            cited = true;
        }
        cited
    }

    fn has_source_basis(&self) -> bool {
        !self.sources.is_empty() && self.uncited_required_tests.is_empty()
    }

    pub(super) fn require_source(&self) -> Result<()> {
        ensure!(
            !self.source_required || self.has_source_basis(),
            "claim policy requires a source for this argument"
        );
        Ok(())
    }

    pub(super) fn finish(mut self, receipt: &mut Receipt) {
        self.checks.end = receipt.checks.len();
        self.branches.end = receipt.branches.len();
        receipt.argument_evidence.push(self);
    }
}

impl Receipt {
    /// A delegated result may cite a contributing route for each side of the judgement.
    /// The witness targets the citing record, preserving its access policy and selector.
    pub(super) fn contributing_sources(&self) -> BTreeSet<SourceUse> {
        use Standing::{Contested, Refuted, Supported};
        let mut pro = BTreeSet::new();
        let mut con = BTreeSet::new();
        for arg in self
            .argument_evidence
            .iter()
            .filter(|a| a.has_source_basis())
        {
            if matches!(arg.result, Some(Supported | Contested)) {
                pro.extend(&arg.sources);
            }
            if matches!(arg.result, Some(Refuted | Contested)) {
                con.extend(&arg.sources);
            }
        }
        match self.result {
            Some(Supported) => pro,
            Some(Refuted) => con,
            Some(Contested) if !pro.is_empty() && !con.is_empty() => {
                pro.append(&mut con);
                pro
            }
            _ => BTreeSet::new(),
        }
    }
}

impl EvaluationContext<'_, '_> {
    pub(super) fn delegated_sources(
        &self,
        id: Id,
        receipt: &Document,
        original_view: &Snapshot,
        proof: &mut ArgumentEvidence,
    ) -> Result<()> {
        proof.signed_sources(id, receipt, self);
        let claim = receipt.one("claim")?;
        // Each signed witness identifies the original citing document. Following that record
        // keeps scoped corrections and private locators attached to their original edge.
        let mut witnesses: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
        for edge in receipt.inputs.iter().filter(|e| e.role == "source-witness") {
            witnesses
                .entry(edge.target)
                .or_default()
                .insert(edge.qualifier.parse().context("invalid source witness")?);
        }
        let mut inputs = BTreeSet::new();
        for (record, wanted) in witnesses {
            let witness = self
                .inventory
                .documents
                .get(&record)
                .context("source witness unavailable")?;
            let bound: BTreeSet<_> = witness
                .inputs
                .iter()
                .filter(|e| match witness.kind {
                    Kind::Assessment => e.role == "source-input",
                    Kind::Derivation => e.role == "manuscript",
                    Kind::Occurrence => e.role == "variant-source",
                    Kind::Argument => matches!(
                        e.role.as_str(),
                        "plan"
                            | "release"
                            | "calibration"
                            | "guarantee"
                            | "reading"
                            | "stability"
                            | "outcome"
                            | "projection"
                            | "proof"
                            | "restricted"
                            | "transcription"
                            | "response"
                            | "source-profile"
                            | "target-profile"
                            | "trace"
                    ),
                    _ => false,
                })
                .map(|e| e.target)
                .collect();
            for source in wanted {
                let target = bound
                    .get(&source)
                    .copied()
                    .or_else(|| self.aliases.members(source).find(|id| bound.contains(id)))
                    .context("source witness does not bind a source")?;
                ensure!(
                    !self.aliases.equivalent(target, claim)
                        && !self.aliases.equivalent(target, self.policy_id),
                    "source witness cites the claim or policy"
                );
                proof.cite(record, target);
            }
            inputs.insert(record);
        }
        inputs.extend(proof.sources.iter().map(|citation| citation.source));
        for input in inputs {
            self.store
                .readable(original_view, input)
                .context("delegated source or witness unavailable at the signed horizon")?;
        }
        Ok(())
    }
}
