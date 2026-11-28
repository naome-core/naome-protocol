//! The part of a receipt attributable to one submitted argument.
use super::{EvaluationContext, Receipt, Standing, WarrantReview};
use crate::{
    profile::{Document, Kind},
    store::Snapshot,
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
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
    /// A one-sided result reached only under a subset of the admitted alternatives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditional_result: Option<Standing>,
    /// Half-open ranges into the receipt's ordered checks and branches.
    pub checks: Range<usize>,
    pub branches: Range<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reviews: Vec<WarrantReview>,
}

fn signed_source_targets(document: &Document, excluded: [Id; 2]) -> impl Iterator<Item = Id> + '_ {
    let mut context: BTreeSet<_> = document
        .inputs
        .iter()
        .filter(|edge| {
            matches!(
                edge.role.as_str(),
                "claim" | "policy" | "snapshot" | "warrant-profile" | "condition"
            )
        })
        .map(|edge| edge.target)
        .collect();
    context.extend(excluded);
    document
        .roles("source-input")
        .filter(move |id| !context.contains(id))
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
            conditional_result: None,
            checks: receipt.checks.len()..receipt.checks.len(),
            branches: receipt.branches.len()..receipt.branches.len(),
            reviews: Vec::new(),
        }
    }

    pub(super) fn record_alternatives(&mut self, alternatives: &[Standing]) {
        use Standing::{Refuted, Supported, Unresolved};
        let observed = alternatives
            .iter()
            .copied()
            .fold(Unresolved, Standing::combine_evidence);
        if matches!(observed, Supported | Refuted) && alternatives.contains(&Unresolved) {
            self.result = Some(Unresolved);
            self.conditional_result = Some(observed);
        } else {
            self.result = Some(observed);
        }
    }

    fn check_unconditional_branches(&self, branches: &[Value]) -> Result<()> {
        if let Some(side @ (Standing::Supported | Standing::Refuted)) = self.result {
            for outcome in branches.iter().filter_map(branch_claim_result) {
                ensure!(
                    serde_json::from_value::<Standing>(outcome.clone())? == side,
                    "recorded argument depends on a branch; reassess before reusing its verdict"
                );
            }
        }
        Ok(())
    }

    fn at_condition(&self, receipt: &Receipt, condition: &Value) -> Result<Option<Standing>> {
        let branches = receipt
            .branches
            .get(self.branches.clone())
            .context("invalid argument branch range")?;
        let mut cases = branches
            .iter()
            .filter(|b| b.get("condition").or_else(|| b.get("notice")) == Some(condition));
        let Some(branch) = cases.next() else {
            // An unrelated condition cannot turn a historical overclaim into a valid warrant.
            self.check_unconditional_branches(branches)?;
            return Ok(None);
        };
        ensure!(
            cases.next().is_none(),
            "ambiguous condition within one argument"
        );
        // A failed method can leave diagnostic branches without an admitted warrant.
        if self.result.unwrap_or(Standing::Unresolved) == Standing::Unresolved
            && self.conditional_result.is_none()
        {
            return Ok(Some(Standing::Unresolved));
        }
        let value = branch_claim_result(branch).context("missing conditional outcome")?;
        Ok(Some(serde_json::from_value(value.clone())?))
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
    ) -> Vec<Id> {
        let sources: Vec<_> =
            signed_source_targets(document, [view.policy_id, self.argument]).collect();
        for &source in &sources {
            self.cite(record, source);
        }
        sources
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

/// Measurement branches retain their physical verdict. Review branches carry the general result.
fn branch_claim_result(branch: &Value) -> Option<&Value> {
    branch.get("result").or_else(|| branch.get("physical"))
}

impl Receipt {
    /// Restrict each argument to the selected case before combining independent warrants.
    pub(crate) fn claim_standing(&self, condition: Option<Id>) -> Result<Standing> {
        use Standing::{Contested, Unresolved};
        let condition = condition.map(serde_json::to_value).transpose()?;
        let mut matched = false;
        let mut warranted = Unresolved;
        let mut conditional = Unresolved;
        for argument in &self.argument_evidence {
            if let Some(condition) = &condition
                && let Some(standing) = argument.at_condition(self, condition)?
            {
                matched = true;
                warranted = warranted.combine_evidence(standing);
                continue;
            }
            warranted = warranted.combine_evidence(argument.result.unwrap_or(Unresolved));
            conditional =
                conditional.combine_evidence(argument.conditional_result.unwrap_or(Unresolved));
        }
        if condition.is_some() {
            ensure!(
                !self.argument_evidence.is_empty() || self.branches.is_empty(),
                "receipt lacks argument attribution; reassess before selecting a condition"
            );
            ensure!(matched, "unknown branch condition");
        }
        // A live counterargument matters even if its conclusion depends on another open case.
        Ok(if warranted.combine_evidence(conditional) == Contested {
            Contested
        } else {
            warranted
        })
    }

    fn conditional_evidence(&self) -> Standing {
        self.argument_evidence
            .iter()
            .filter_map(|arg| arg.conditional_result)
            .fold(Standing::Unresolved, Standing::combine_evidence)
    }

    /// Only a complete, open claim can carry a one-sided conclusion through delegation.
    pub(super) fn conditional_side(&self) -> Option<Standing> {
        if !self.horizon_complete || self.result != Some(Standing::Unresolved) {
            return None;
        }
        match self.conditional_evidence() {
            side @ (Standing::Supported | Standing::Refuted) => Some(side),
            _ => None,
        }
    }

    /// A stored claim-level warrant can be reused only with the scope its branches establish.
    pub(crate) fn check_branch_warrants(&self) -> Result<()> {
        for argument in &self.argument_evidence {
            let branches = self
                .branches
                .get(argument.branches.clone())
                .context("invalid argument branch range")?;
            argument.check_unconditional_branches(branches)?;
        }
        Ok(())
    }

    /// A delegated result may cite a contributing route for each side of the judgement.
    /// The witness targets the citing record, preserving its access policy and selector.
    pub(super) fn contributing_sources(&self) -> BTreeSet<SourceUse> {
        use Standing::{Contested, Refuted, Supported};
        if let Some(side) = self.conditional_side() {
            return self
                .argument_evidence
                .iter()
                .filter(|arg| arg.conditional_result == Some(side) && arg.has_source_basis())
                .flat_map(|arg| arg.sources.iter().copied())
                .collect();
        }
        let mut pro = BTreeSet::new();
        let mut con = BTreeSet::new();
        for arg in self
            .argument_evidence
            .iter()
            .filter(|a| a.has_source_basis())
        {
            let side = if self.result == Some(Contested) {
                arg.conditional_result.or(arg.result)
            } else {
                arg.result
            };
            if matches!(side, Some(Supported | Contested)) {
                pro.extend(&arg.sources);
            }
            if matches!(side, Some(Refuted | Contested)) {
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
            let bound: BTreeSet<_> = if witness.kind == Kind::Assessment {
                signed_source_targets(witness, [claim, self.policy_id]).collect()
            } else {
                witness
                    .inputs
                    .iter()
                    .filter(|e| match witness.kind {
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
                    .collect()
            };
            for source in wanted {
                let target = bound
                    .get(&source)
                    .copied()
                    .context("source witness does not bind a source")?;
                ensure!(
                    target != claim && target != self.policy_id,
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
