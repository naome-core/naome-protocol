//! The part of a receipt attributable to one submitted argument.
use super::{EvaluationContext, MeasurementUse, Receipt, Standing, WarrantReview};
use crate::{
    profile::{Document, Kind},
    store::{Archive, Closure, InventoryReader, ReadBudget, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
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

use WarrantBasis::Delegated;

// One declaration supplies exact dispatch, claim bindings and CLI discovery.
// Unknown names can travel in a record but carry no native warrant.
macro_rules! methods {
    ($($method:ident => $name:expr, $basis:ident, $roles:expr;)*) => {
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Method { $($method,)* Unregistered }

        impl Method {
            #[cfg(feature = "cli")]
            pub(crate) fn bindings() -> serde_json::Value {
                serde_json::json!({$(
                    ($name): {"basis":Self::$method.basis(), "operands":Self::$method.operands()},
                )*})
            }

            pub(crate) fn identify(name: &str) -> Self {
                $(if name == $name { return Self::$method; })*
                Self::Unregistered
            }

            fn basis(self) -> Option<WarrantBasis> {
                match self {
                    $(Self::$method => Some(WarrantBasis::$basis),)*
                    Self::Unregistered => None,
                }
            }

            pub(super) fn operands(self) -> &'static [&'static str] {
                match self {
                    $(Self::$method => $roles,)*
                    Self::Unregistered => &[],
                }
            }
        }
    };
}

methods! {
    DefinedRule => crate::science::METHOD, Computed, &[crate::science::RULE_ROLE, "input", "reading", "outcome", crate::science::CLAIM_INPUT_ROLE];
    CertifiedHull => "certified-hull", Attested, &["projection"];
    SignedTests => "signed-tests", Attested, &["test"];
    ReviewedWarrant => super::reviewed_warrant::METHOD, Reviewed, &["warrant-profile", "review"];
    Delegated => "delegated", Delegated, &["receipt"];

}

impl Document {
    fn argument_method_name(&self) -> Option<&str> {
        if self.kind != Kind::Argument {
            return None;
        }
        self.text_field("method")
    }

    pub(crate) fn argument_method(&self) -> Option<Method> {
        self.argument_method_name().map(Method::identify)
    }

    pub(super) fn require_argument_method(&self) -> Result<Method> {
        // These diagnostics are also frozen in unresolved assessment transcripts.
        self.argument_method().with_context(|| {
            if self.fields.contains_key("method") {
                "invalid method"
            } else {
                "missing method"
            }
        })
    }
}

pub(crate) fn check_operand(claim: &Document, argument: &Document, role: &str) -> Result<()> {
    fn bindings<'a>(doc: &'a Document, role: &str) -> BTreeSet<(Id, &'a str)> {
        doc.inputs
            .iter()
            .filter(|edge| edge.role == role)
            .map(|edge| (edge.target, edge.qualifier.as_str()))
            .collect()
    }
    if claim.roles(role).next().is_some() {
        ensure!(
            bindings(claim, role) == bindings(argument, role),
            "argument {role} differs from the claim"
        );
    }
    Ok(())
}

crate::profile::unique_json::json_object! {
    /// Read the citing record at the pinned head to recover the exact edge and its locator.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct SourceUse {
        pub record: Id,
        pub source: Id,
    }
}

crate::profile::unique_json::json_object! {
    #[derive(PartialEq, Debug, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct ArgumentEvidence {
        pub argument: Id,
        #[serde(deserialize_with = "Option::deserialize")]
        pub method: Option<String>,
        #[serde(deserialize_with = "Option::deserialize")]
        pub basis: Option<WarrantBasis>,
        pub source_required: bool,
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        pub sources: BTreeSet<SourceUse>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        pub uncited_required_tests: BTreeSet<String>,
        #[serde(deserialize_with = "Option::deserialize")]
        pub result: Option<Standing>,
        /// A one-sided result reached only under a subset of the admitted alternatives.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub conditional_result: Option<Standing>,
        /// An aggregate conflict with no case branches was explicitly checked as unconditional.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub unconditional_delegated_conflict: bool,
        /// A signed aggregate can survive even when its conditional attribution is unavailable.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub case_attribution_missing: bool,
        /// The signed input contains only qualitative warrants at its aggregate scope.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub qualitative_only: bool,
        /// Every named case of this delegation was checked for its own typed contributions.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub report_cases_checked: bool,
        /// Half-open ranges into the receipt's ordered checks and branches.
        #[serde(deserialize_with = "index_range")]
        pub checks: Range<usize>,
        #[serde(deserialize_with = "index_range")]
        pub branches: Range<usize>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub reviews: Vec<WarrantReview>,
    }
}

// Serde's Range also accepts positional arrays. Receipts require named bounds.
fn index_range<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Range<usize>, D::Error> {
    crate::profile::unique_json::json_object! {
        #[derive(Serialize)]
        #[serde(deny_unknown_fields)]
        struct Bounds {
            start: usize,
            end: usize,
        }
    }
    Bounds::deserialize(input).map(|bounds| bounds.start..bounds.end)
}

fn signed_source_targets<'a>(
    document: &'a Document,
    excluded: [Id; 2],
    inventory: &'a super::ReadInventory,
) -> impl Iterator<Item = Id> + 'a {
    let mut context = BTreeSet::from(excluded);
    let mut alternatives = Vec::new();
    let mut known = true;
    for link in &document.inputs {
        match link.role.as_str() {
            "warrant-profile" => {
                known &= inventory.documents.contains_key(&link.target);
                alternatives.extend(inventory.review_alternatives.get(&link.target));
            }
            "claim" | "policy" | "snapshot" | "condition" => {}
            _ => continue,
        }
        context.insert(link.target);
    }
    document.roles("source-input").filter(move |id| {
        known && !context.contains(id) && alternatives.iter().all(|cases| !cases.contains(id))
    })
}

impl ArgumentEvidence {
    pub(super) fn new(
        argument: Id,
        document: Option<&Document>,
        required: bool,
        receipt: &Receipt,
    ) -> Self {
        let method = document.and_then(Document::argument_method_name);
        let basis = method.and_then(|name| Method::identify(name).basis());
        Self {
            argument,
            method: method.map(str::to_owned),
            basis,
            source_required: required,
            sources: BTreeSet::new(),
            uncited_required_tests: BTreeSet::new(),
            result: None,
            conditional_result: None,
            unconditional_delegated_conflict: false,
            case_attribution_missing: false,
            qualitative_only: false,
            report_cases_checked: false,
            checks: receipt.checks.len()..receipt.checks.len(),
            branches: receipt.branches.len()..receipt.branches.len(),
            reviews: Vec::new(),
        }
    }

    pub(crate) fn branches_in<'a>(
        &self,
        receipt: &'a Receipt,
    ) -> Result<&'a [super::ReceiptBranch]> {
        receipt
            .branches
            .get(self.branches.clone())
            .context("invalid argument branch range")
    }

    fn check_unconditional_branches(&self, branches: &[super::ReceiptBranch]) -> Result<()> {
        if let Some(side @ (Standing::Supported | Standing::Refuted)) = self.result {
            for outcome in branches.iter().filter_map(super::ReceiptBranch::standing) {
                ensure!(
                    outcome == side,
                    "recorded argument depends on a branch; reassess before reusing its verdict"
                );
            }
        }
        Ok(())
    }

    fn is_open(&self) -> bool {
        matches!(self.result, None | Some(Standing::Unresolved))
            && self.conditional_result.is_none()
    }

    pub(super) fn branch_warrant(&self, branch: &super::ReceiptBranch) -> Result<CaseWarrant> {
        use Standing::{Refuted, Supported, Unresolved};
        // Diagnostic branches from a failed warrant cannot supply evidence.
        if self.is_open() {
            return Ok(CaseWarrant::OPEN);
        }
        let result = branch.standing().context("missing conditional outcome")?;
        let conditional_result = match branch {
            super::ReceiptBranch::Delegated {
                conditional_result, ..
            } => *conditional_result,
            _ if self.basis == Some(Delegated) => {
                anyhow::bail!("missing delegated conditional result")
            }
            _ => None,
        };
        ensure!(
            conditional_result.is_none()
                || (result == Unresolved
                    && matches!(conditional_result, Some(Supported | Refuted))),
            "invalid conditional warrant"
        );
        Ok(CaseWarrant {
            result,
            conditional_result,
        })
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
        let sources: Vec<_> = signed_source_targets(
            document,
            [view.policy_id, self.argument],
            view.evidence.inventory,
        )
        .collect();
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

/// A selected case can still depend on another argument's unresolved alternatives.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CaseWarrant {
    pub(crate) result: Standing,
    pub(super) conditional_result: Option<Standing>,
}

impl CaseWarrant {
    pub(super) const OPEN: Self = Self {
        result: Standing::Unresolved,
        conditional_result: None,
    };

    pub(super) fn review(accepted: bool, polarity: &str) -> Self {
        let result = match (accepted, polarity) {
            (false, _) => Standing::Unresolved,
            (true, "pro") => Standing::Supported,
            (true, _) => Standing::Refuted,
        };
        Self {
            result,
            ..Self::OPEN
        }
    }
}

/// Count possible sides once. A named case substitutes its contributions
/// with signed deltas, so no case needs a copy of the complete argument list.
#[derive(Clone, Copy, Default)]
pub(crate) struct Warrants {
    pro: isize,
    con: isize,
    decided: isize,
    open: isize,
}

impl Warrants {
    fn count(&mut self, standing: Standing, conditional: Option<Standing>, delta: isize) {
        use Standing::{Contested, Refuted, Supported, Unresolved};
        let possible = standing.combine_evidence(conditional.unwrap_or(Unresolved));
        self.pro += delta * isize::from(matches!(possible, Supported | Contested));
        self.con += delta * isize::from(matches!(possible, Refuted | Contested));
        if standing == Unresolved {
            self.open += delta;
        } else {
            self.decided += delta;
        }
    }

    pub(crate) fn include(&mut self, standing: Standing) {
        self.count(standing, None, 1);
    }

    pub(crate) fn is_empty(self) -> bool {
        self.open + self.decided == 0
    }

    pub(super) fn has_open(self) -> bool {
        self.open > 0
    }

    fn conclude(self, conditional: bool) -> CaseWarrant {
        use Standing::*;
        let result = match (self.pro > 0, self.con > 0) {
            (true, true) => Contested,
            (true, false) => Supported,
            (false, true) => Refuted,
            (false, false) => Unresolved,
        };
        if conditional && matches!(result, Supported | Refuted) {
            CaseWarrant {
                conditional_result: Some(result),
                ..CaseWarrant::OPEN
            }
        } else {
            CaseWarrant {
                result,
                ..CaseWarrant::OPEN
            }
        }
    }

    // One decisive argument can decide a claim. A verdict over alternatives
    // needs every alternative to agree. Neither rule can conceal a conflict.
    fn case_warrant(self) -> CaseWarrant {
        self.conclude(self.decided == 0)
    }

    pub(crate) fn alternatives(self) -> CaseWarrant {
        self.conclude(self.has_open())
    }
}

impl Receipt {
    /// Checks can also belong to the whole receipt. Each scientific branch belongs to one argument.
    pub(crate) fn validate_argument_ranges(&self) -> Result<()> {
        let mut previous_check_end = 0;
        let mut claimed = vec![false; self.branches.len()];
        for argument in &self.argument_evidence {
            ensure!(
                (argument.basis == Some(Delegated)
                    && argument.method.as_deref().map(Method::identify) == Some(Method::Delegated))
                    || !(argument.unconditional_delegated_conflict
                        || argument.case_attribution_missing
                        || argument.qualitative_only
                        || argument.report_cases_checked),
                "delegation evidence requires a delegated argument"
            );
            let checks = &argument.checks;
            ensure!(
                previous_check_end <= checks.start && self.checks.get(checks.clone()).is_some(),
                "invalid argument check ranges"
            );
            previous_check_end = checks.end;
            let branches = claimed
                .get_mut(argument.branches.clone())
                .context("invalid argument branch range")?;
            ensure!(
                !branches.contains(&true),
                "overlapping argument branch ranges"
            );
            branches.fill(true);
        }
        ensure!(!claimed.contains(&false), "unattributed scientific branch");
        Ok(())
    }

    fn warrants(&self) -> Warrants {
        let mut all = Warrants::default();
        for arg in &self.argument_evidence {
            all.count(
                arg.result.unwrap_or(Standing::Unresolved),
                arg.conditional_result,
                1,
            );
        }
        all
    }

    pub(super) fn conflicting_arguments(&self) -> bool {
        self.warrants().case_warrant().result == Standing::Contested
    }

    /// Evaluate every named case once. Delegation and review use the same projection.
    pub(super) fn case_warrants(&self) -> Result<Option<BTreeMap<Id, CaseWarrant>>> {
        if self.argument_evidence.is_empty() && !self.branches.is_empty() {
            return Ok(None);
        }
        let all = self.warrants();
        let mut cases = BTreeMap::new();
        let mut missing_attribution = false;
        for arg in &self.argument_evidence {
            let branches = arg.branches_in(self)?;
            arg.check_unconditional_branches(branches)?;
            let ordinary = arg.result.unwrap_or(Standing::Unresolved);
            missing_attribution |= arg.case_attribution_missing && !arg.is_open();
            if missing_attribution {
                continue;
            }
            let mut seen = BTreeSet::new();
            for branch in branches {
                if arg.basis == Some(Delegated)
                    && matches!(branch, super::ReceiptBranch::Score { result: None, .. })
                {
                    continue;
                }
                let Some(id) = branch.condition() else {
                    continue;
                };
                ensure!(seen.insert(id), "ambiguous condition within one argument");
                let counts = cases.entry(id).or_insert(all);
                counts.count(ordinary, arg.conditional_result, -1);
                let warrant = arg.branch_warrant(branch)?;
                counts.count(warrant.result, warrant.conditional_result, 1);
            }
            if arg.basis == Some(Delegated)
                && seen.is_empty()
                && !arg.unconditional_delegated_conflict
                && (ordinary == Standing::Contested || arg.conditional_result.is_some())
            {
                anyhow::bail!("delegated aggregate lacks case attribution");
            }
        }
        Ok((!missing_attribution).then(|| {
            cases
                .into_iter()
                .map(|(id, counts)| (id, counts.case_warrant()))
                .collect()
        }))
    }

    /// Return the ordinary standing only when the policy uses that aggregation.
    /// A typed judgment, including an open one, cannot be reduced to a standing.
    pub fn claim_standing(&self, condition: Option<Id>) -> Result<Standing> {
        ensure!(
            self.judgment.is_none(),
            crate::science::Problem::TypedJudgment
        );
        let result = match condition {
            Some(id) => {
                self.case_warrants()?
                    .context(
                        "receipt lacks case attribution; reassess before selecting a condition",
                    )?
                    .get(&id)
                    .context("unknown branch condition")?
                    .result
            }
            None => self.warrants().case_warrant().result,
        };
        Ok(if self.horizon_complete {
            result
        } else {
            Standing::Unresolved
        })
    }

    /// Only a complete, open claim can carry a one-sided conclusion through delegation.
    pub(super) fn conditional_side(&self) -> Option<Standing> {
        if !self.horizon_complete || self.result != Some(Standing::Unresolved) {
            return None;
        }
        let side = self
            .argument_evidence
            .iter()
            .filter_map(|arg| arg.conditional_result)
            .fold(Standing::Unresolved, Standing::combine_evidence);
        matches!(side, Standing::Supported | Standing::Refuted).then_some(side)
    }

    /// A stored claim-level warrant can be reused only with the scope its branches establish.
    pub(crate) fn check_branch_warrants(&self) -> Result<()> {
        for argument in &self.argument_evidence {
            let branches = argument.branches_in(self)?;
            argument.check_unconditional_branches(branches)?;
        }
        Ok(())
    }

    /// A delegated result may cite a contributing route for each side of the judgement.
    /// The witness targets the citing record, preserving its access policy and selector.
    pub(super) fn contributing_sources(&self) -> BTreeSet<SourceUse> {
        use Standing::{Contested, Refuted, Supported, Unresolved};
        let conditional = self.conditional_side();
        let mut sources = BTreeSet::new();
        let mut observed = Unresolved;
        for arg in self
            .argument_evidence
            .iter()
            .filter(|a| a.has_source_basis())
        {
            if self.result.is_none()
                && self.judgment.is_none()
                && arg
                    .branches_in(self)
                    .is_ok_and(|branches| branches.iter().any(|b| b.score().is_some()))
            {
                sources.extend(&arg.sources);
                continue;
            }
            let side = match (conditional, self.result) {
                (Some(side), _) if arg.conditional_result == Some(side) => side,
                (_, Some(Contested)) => arg.conditional_result.or(arg.result).unwrap_or(Unresolved),
                (_, Some(side @ (Supported | Refuted)))
                    if arg.result == Some(side) || arg.result == Some(Contested) =>
                {
                    side
                }
                _ => continue,
            };
            if side != Unresolved {
                observed = observed.combine_evidence(side);
                sources.extend(&arg.sources);
            }
        }
        // A conflict needs cited support for both sides, even if they cite the same source.
        if self.result == Some(Contested) && observed != Contested {
            sources.clear();
        }
        sources
    }
}

impl EvaluationContext<'_, '_> {
    /// The full walk must check access, limits and availability even along
    /// history links. Only a complete graph can be narrowed without I/O.
    pub(super) fn premise_walk(
        &self,
        root: Id,
        document: Option<&Document>,
        rule: Option<&crate::science::BoundRule<'_>>,
        checked: Option<&BTreeSet<Id>>,
    ) -> Result<(Closure, Option<Closure>)> {
        let method = document.and_then(Document::argument_method);
        let filter_history = matches!(method, Some(Method::DefinedRule | Method::Delegated))
            || document.is_some_and(|doc| doc.kind == Kind::Derivation);
        let mut envelopes = BTreeMap::new();
        let mut history = false;
        let budget = self.argument_budget;
        let docs = &self.evidence.inventory.documents;
        let horizon = self.evidence.horizon;
        let full = if filter_history {
            crate::science::walk_sources(
                &[root],
                budget,
                |_| true,
                |id, mode| {
                    if mode == crate::science::Read::ChunkAccess {
                        horizon.readable(id)?;
                        Ok(vec![])
                    } else {
                        Ok(horizon.resolve(id)?.0)
                    }
                },
                |id, record, _| {
                    let mut inputs = vec![record.profile, record.access];
                    if let Some(doc) = docs.get(&id) {
                        history |= doc.inputs.iter().any(|e| {
                            doc.dependency_role(e) == crate::profile::DependencyRole::History
                        });
                    } else {
                        inputs.extend(record.edges.iter().map(|e| e.target));
                    }
                    envelopes.insert(id, inputs);
                    Ok(())
                },
            )?
        } else {
            horizon.evidence_walk(&[root], budget, |_, _| false)
        };
        let complete = full.frontier.is_empty();
        // Comparison history is not provenance for the current inputs. Remove
        // it once from both the correction graph and the warrant graph.
        let full = if complete && history {
            Archive::walk_inputs(&[root], budget, crate::store::EVIDENCE_DEPTH, |id| {
                let mut inputs = envelopes.get(&id).cloned().unwrap_or_default();
                if let Some(doc) = docs.get(&id) {
                    inputs.extend(doc.active_links().map(|edge| edge.target));
                }
                Ok(inputs)
            })?
        } else {
            full
        };
        let mut recorded = super::correction::RecordedUses::default();
        if let (Some(rule), Some(argument)) = (rule, document) {
            recorded.include(root, argument, rule);
        } else if complete
            && method == Some(Method::Delegated)
            && let Ok(grants) = self.policy_part(&self.grants, crate::science::Grants::read)
        {
            recorded = super::correction::RecordedUses::resolve(
                docs,
                full.visited.iter().copied(),
                grants.clone(),
                budget,
            );
        }
        // An interpretation selects already evaluated arguments. They retain
        // their scoped checks. A second path through an input, plan or method
        // is an independent use, even when it reaches the same record.
        let selected = checked.filter(|ids| {
            complete
                && document.is_some_and(|doc| {
                    doc.kind == Kind::Derivation
                        && doc.roles("argument").any(|id| ids.contains(&id))
                })
        });
        if recorded.is_empty() && selected.is_none() {
            return Ok((full, None));
        }
        // Cut the incoming use, never the record. Another premise can reach
        // the same occurrence and still needs its complete original chain.
        let mut fields = BTreeSet::new();
        let mut active =
            Archive::walk_inputs(&[root], budget, crate::store::EVIDENCE_DEPTH, |id| {
                ensure!(full.visited.contains(&id), "unavailable premise");
                let mut inputs = envelopes.get(&id).cloned().unwrap_or_default();
                if let Some(doc) = docs.get(&id) {
                    for edge in &doc.inputs {
                        if complete
                            && doc.dependency_role(edge) == crate::profile::DependencyRole::History
                        {
                            continue;
                        }
                        if recorded.repeated(id, edge)
                            || (id == root
                                && edge.role == "argument"
                                && selected.is_some_and(|ids| ids.contains(&edge.target)))
                        {
                            continue;
                        }
                        if recorded.fields(id, edge)
                            && let Some(headers) = envelopes.get(&edge.target)
                            && headers.iter().all(|h| full.visited.contains(h))
                        {
                            fields.insert(edge.target);
                            fields.extend(headers);
                        } else {
                            inputs.push(edge.target);
                        }
                    }
                }
                Ok(inputs)
            })?;
        active.visited.extend(fields);
        // A cut walk cannot resolve an input skipped by the full walk.
        // Preserve both limits before classifying a read as unavailable.
        for (id, reasons) in &mut active.frontier {
            use crate::store::DependencyGap;
            if let Some(original) = full.frontier.get(id) {
                let limited = |reason| reasons.contains(&reason) || original.contains(&reason);
                *reasons = DependencyGap::reasons(
                    limited(DependencyGap::StepBudget),
                    limited(DependencyGap::DepthLimit),
                );
            }
        }
        Ok((full, Some(active)))
    }

    /// Apply the same scientific bindings when computing a warrant and when
    /// relying on a native computation preserved inside a signed assessment.
    pub(super) fn check_claim_bindings(
        &self,
        method: Method,
        claim: &Document,
        argument: &Document,
    ) -> Result<()> {
        for &role in method.operands() {
            check_operand(claim, argument, role)?;
        }
        let predicate = claim.builtin_predicate();
        if claim.has_science_rule()
            || claim.roles(crate::science::GOAL_TYPE_ROLE).next().is_some()
            || (predicate == Some(crate::science::GOAL_PREDICATE)
                && claim.fields.contains_key("goal"))
        {
            ensure!(
                method == Method::DefinedRule,
                "a pinned rule or formal goal requires a checked computation"
            );
        }
        if claim.report_rule() {
            ensure!(
                !claim.has_science_rule()
                    && claim.roles(crate::science::GOAL_TYPE_ROLE).next().is_none()
                    && matches!(
                        method,
                        Method::DefinedRule | Method::ReviewedWarrant | Method::Delegated
                    ),
                crate::science::Problem::Incompatible
            );
            ensure!(
                !claim.fields.contains_key("statement")
                    || claim.field::<&str>("statement")? == claim.report_statement(),
                crate::science::Problem::ConclusionMismatch
            );
        }
        if method == Method::CertifiedHull {
            let projection = self.doc(argument.one("projection")?, Kind::Projection)?;
            ensure!(
                MeasurementUse::from_reading(projection).required()?
                    == MeasurementUse::from_reading(claim).required()?,
                "certified measurement event or mode differs from the claim"
            );
        }
        Ok(())
    }

    /// A historical signature attests to the recorded decision. Reuse of a native
    /// computation also requires the current rule to establish the same result.
    pub(super) fn check_forwarded_bindings(
        &self,
        claim_id: Id,
        claim: &Document,
        (receipt, policy): (&Receipt, Id),
        bytes: &mut ReadBudget,
    ) -> Result<BTreeSet<SourceUse>> {
        let mut verified = BTreeMap::new();
        let mut sources = BTreeSet::new();
        let mut remaining = self.argument_budget;
        let mut pending = Vec::new();
        let mut current: Option<(Receipt, Id)> = None;
        loop {
            let (transcript, issuer) = current
                .as_ref()
                .map_or((receipt, policy), |(r, id)| (r, *id));
            let mut issuer_grants = None;
            for evidence in &transcript.argument_evidence {
                let branches = evidence.branches_in(transcript)?;
                let scores = branches.iter().any(|b| b.score().is_some());
                if !scores && evidence.is_open() {
                    continue;
                }
                let arg = self.doc(evidence.argument, Kind::Argument)?;
                ensure!(
                    arg.one("claim")? == claim_id && arg.same_context(claim),
                    "recorded argument targets another claim; reassess"
                );
                let method = arg.require_argument_method()?;
                ensure!(
                    !scores || matches!(method, Method::DefinedRule | Method::Delegated),
                    "a disclosed forecast requires direct verification"
                );
                ensure!(
                    evidence.method.as_deref() == arg.argument_method_name()
                        && evidence.basis == method.basis(),
                    "recorded warrant misidentifies the method or its basis"
                );
                // Cache by the record that supplies the decision. Several arguments
                // can forward one assessment. The argument itself must still bind the claim.
                let (key, record) = if method == Method::Delegated {
                    self.delegated_assessment(claim, arg)?
                } else {
                    (evidence.argument, arg)
                };
                let checked = match verified.entry(key) {
                    Entry::Occupied(slot) => slot.into_mut(),
                    Entry::Vacant(slot) if method == Method::Delegated => {
                        let nested = super::replay::delegated_transcript(record)?;
                        let (warrant, cases) = super::outcomes::DelegatedCases::project(
                            claim,
                            record,
                            nested.as_ref(),
                        )?;
                        if let Some(nested) = nested {
                            pending.push((nested, record.one("policy")?));
                        }
                        slot.insert(Some((warrant, CheckedBranches::Delegated(cases))))
                    }
                    Entry::Vacant(slot) => {
                        ensure!(
                            method != Method::Unregistered,
                            "unknown recorded warrant; reassess"
                        );
                        self.check_claim_bindings(method, claim, arg)?;
                        if method != Method::DefinedRule {
                            slot.insert(None);
                            continue;
                        }
                        let mut out = Receipt::default();
                        let mut proof = ArgumentEvidence::new(key, Some(arg), false, &out);
                        let (warrant, inspected_only) = self
                            .defined_rule(
                                (claim, arg, self.bind_rule(claim, arg, key, remaining)),
                                &mut proof,
                                &mut out,
                                (&mut Default::default(), &mut Default::default()),
                                bytes,
                                Some(&mut remaining),
                            )
                            .context("reassess the recorded scientific warrant")?;
                        slot.insert(Some((
                            warrant,
                            CheckedBranches::Sources(proof.sources, out.branches, inspected_only),
                        )))
                    }
                };
                let Some((warrant, expected)) = checked.as_ref() else {
                    continue;
                };
                let score = claim.score_only();
                ensure!(
                    evidence.result == (!score).then_some(warrant.result)
                        && evidence.conditional_result
                            == warrant.conditional_result.filter(|_| !score),
                    "recorded warrant differs from the checked evidence; reassess"
                );
                match expected {
                    CheckedBranches::Sources(expected, reports, inspected_only) => {
                        use super::ReceiptBranch::Calculation;
                        let grants = match &issuer_grants {
                            Some(grants) => grants,
                            None => issuer_grants.insert(crate::science::Grants::read(
                                self.doc(issuer, Kind::Policy)?,
                            )?),
                        };
                        ensure!(
                            matches!((branches,reports.as_slice()),
                                  ([actual @ ..,Calculation{calculation:a}],[verified @ ..,Calculation{calculation:b}])
                                  if actual==verified && a.same_evidence(b, grants, inspected_only)),
                            if claim.report_rule() {
                                "delegated report differs from the signed observation"
                            } else {
                                "recorded computation differs from the checked evidence; reassess"
                            }
                        );
                        ensure!(
                            evidence.sources == *expected,
                            "recorded calculation cites other sources"
                        );
                        sources.extend(expected);
                    }
                    CheckedBranches::Delegated(expected) => expected.check(evidence, branches)?,
                }
            }
            current = pending.pop();
            if current.is_none() {
                break;
            }
        }
        Ok(sources)
    }

    pub(super) fn delegated_assessment(
        &self,
        claim: &Document,
        argument: &Document,
    ) -> Result<(Id, &Document)> {
        let id = argument.one("receipt")?;
        let receipt = self.doc(id, Kind::Assessment)?;
        ensure!(
            receipt.same_context(claim)
                && receipt.one("claim")? == argument.one("claim")?
                && (!receipt.fields.contains_key("original_transcript")
                    || receipt
                        .inputs
                        .iter()
                        .filter(|link| link.role == crate::science::RULE_ROLE)
                        .eq(claim.science_rules()))
                && receipt.score_only() == claim.score_only()
                && receipt.field::<&str>("predicate")? == claim.field::<&str>("predicate")?,
            "delegated receipt target mismatch"
        );
        Ok((id, receipt))
    }

    pub(super) fn delegated_sources(
        &self,
        id: Id,
        receipt: &Document,
        original_view: &Snapshot,
        proof: &mut ArgumentEvidence,
        computed: &BTreeSet<SourceUse>,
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
                .evidence
                .inventory
                .documents
                .get(&record)
                .context("source witness unavailable")?;
            let bound: BTreeSet<_> = if witness.kind == Kind::Assessment {
                signed_source_targets(witness, [claim, self.policy_id], self.evidence.inventory)
                    .collect()
            } else {
                // Reviews and tests cite through signed records. Only a
                // certified projection is a direct, uncomputed citation.
                let certified = witness.argument_method() == Some(Method::CertifiedHull);
                witness
                    .inputs
                    .iter()
                    .filter(|e| {
                        (certified && e.role == "projection")
                            || computed.contains(&SourceUse {
                                record,
                                source: e.target,
                            })
                    })
                    .map(|e| e.target)
                    .collect()
            };
            for source in wanted {
                ensure!(
                    bound.contains(&source),
                    "source witness does not bind a source"
                );
                ensure!(
                    source != claim && source != self.policy_id,
                    "source witness cites the claim or policy"
                );
                proof.cite(record, source);
            }
            inputs.insert(record);
        }
        ensure!(
            !receipt.score_only() || computed.is_subset(&proof.sources),
            "missing signed forecast witness"
        );
        inputs.extend(proof.sources.iter().map(|citation| citation.source));
        let original = InventoryReader::materialized(self.evidence.horizon.archive, original_view);
        for input in inputs {
            original
                .readable(input)
                .context("delegated source or witness unavailable at the signed horizon")?;
        }
        Ok(())
    }
}

enum CheckedBranches {
    Sources(BTreeSet<SourceUse>, Vec<super::ReceiptBranch>, BTreeSet<Id>),
    Delegated(super::outcomes::DelegatedCases),
}
