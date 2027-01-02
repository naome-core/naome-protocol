//! The part of a receipt attributable to one submitted argument.
use super::{EvaluationContext, MeasurementUse, Receipt, ReceiptBranch, Standing, WarrantReview};
use crate::prelude::*;
use crate::science::{CHECKER_ROLE, GOAL_TYPE_ROLE, Problem};
use crate::store::{InventoryReader, Snapshot};
use std::ops::Range;

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WarrantBasis {
    Computed,
    Reviewed,
    Attested,
    Delegated,
}

use super::usage::{OUTCOME, PROJECTION, RECEIPT};
use WarrantBasis::Delegated;

// One declaration supplies exact dispatch, claim bindings and CLI discovery.
// Unknown names can travel in a record but carry no native warrant.
macro_rules! methods {
    ($($method:ident => $name:expr, $basis:ident, $roles:expr;)*) => {
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Method { $($method,)* Custom }

        impl Method {
            #[cfg(feature = "cli")]
            pub(crate) fn bindings() -> serde_json::Value {
                json!({$(
                    ($name): {"basis":Self::$method.basis(), "operands":Self::$method.operands()},
                )*})
            }

            pub(crate) fn identify(name: &str) -> Self {
                $(if name == $name { return Self::$method; })*
                Self::Custom
            }

            pub(super) fn basis(self) -> Option<WarrantBasis> {
                match self {
                    $(Self::$method => Some(WarrantBasis::$basis),)*
                    Self::Custom => None,
                }
            }

            pub(crate) fn operands(self) -> &'static [&'static str] {
                match self {
                    $(Self::$method => $roles,)*
                    Self::Custom => &[CHECKER_ROLE, "input", "witness", crate::science::CLAIM_INPUT_ROLE],
                }
            }
        }
    };
}

methods! {
    DefinedRule => crate::science::METHOD, Computed, &[crate::science::RULE_ROLE, "input", "reading", OUTCOME, crate::science::CLAIM_INPUT_ROLE];
    CertifiedHull => crate::projection::REGISTERED, Attested, &[PROJECTION];
    SignedTests => "signed-tests", Attested, &["test"];
    ReviewedWarrant => super::reviewed_warrant::METHOD, Reviewed, &["warrant-profile", "review"];
    Delegated => "delegated", Delegated, &[RECEIPT];

}

impl Document {
    pub(super) fn argument_method_name(&self) -> Option<&str> {
        if self.kind != Kind::Argument {
            return None;
        }
        self.text_field("method")
    }

    pub(crate) fn argument_method(&self) -> Option<Method> {
        self.argument_method_name().map(Method::identify)
    }

    /// Structural selection only. Admission still requires the exact profile and application.
    pub(super) fn uses_program(&self) -> bool {
        match self.argument_method() {
            Some(Method::DefinedRule) => true,
            Some(Method::Custom) => self.has_role(CHECKER_ROLE),
            _ => false,
        }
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
    if claim.has_role(role) {
        ensure!(
            claim.role_bindings(role) == argument.role_bindings(role),
            "argument {role} differs from the claim"
        );
    }
    Ok(())
}

json_object! {
    /// Read the citing record at the pinned head to recover the exact edge and its locator.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct SourceUse {
        pub record: Id,
        pub source: Id,
    }
}

json_object! {
    #[derive(PartialEq, Debug)]
    pub struct ArgumentEvidence {
        pub argument: Id,
        #[serde(deserialize_with = "Option::deserialize")]
        pub method: Option<String>,
        #[serde(deserialize_with = "Option::deserialize")]
        pub basis: Option<WarrantBasis>,
        pub source_required: bool,
        #[serde(deserialize_with = "unique_json::set")]
        pub sources: BTreeSet<SourceUse>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        #[serde(deserialize_with = "unique_json::set")]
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
    json_object! {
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

    pub(crate) fn in_receipt<'a>(&'a self, receipt: &'a Receipt) -> Result<ArgumentView<'a>> {
        Ok(ArgumentView {
            proof: self,
            checks: receipt
                .checks
                .get(self.checks.clone())
                .context("invalid argument check ranges")?,
            branches: receipt
                .branches
                .get(self.branches.clone())
                .context("invalid argument branch range")?,
        })
    }

    fn warrant(&self) -> CaseWarrant {
        CaseWarrant {
            result: self.result.unwrap_or(Standing::Unresolved),
            conditional_result: self.conditional_result,
        }
    }

    pub(super) fn is_open(&self) -> bool {
        self.warrant() == CaseWarrant::OPEN
    }

    pub(super) fn branch_warrant(&self, branch: &ReceiptBranch) -> Result<CaseWarrant> {
        use Standing::{Refuted, Supported, Unresolved};
        // Diagnostic branches from a failed warrant cannot supply evidence.
        if self.is_open() {
            return Ok(CaseWarrant::OPEN);
        }
        let result = branch.standing().context("missing conditional outcome")?;
        let conditional_result = match branch {
            ReceiptBranch::Delegated {
                conditional_result, ..
            } => *conditional_result,
            _ if self.basis == Some(Delegated) => {
                bail!("missing delegated conditional result")
            }
            _ => None,
        };
        ensure!(
            conditional_result.is_none()
                || result == Unresolved && matches!(conditional_result, Some(Supported | Refuted)),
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
            [view.query.policy, self.argument],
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

    pub(super) fn finish(mut self, receipt: &mut Receipt, earlier: super::OpenTasks) {
        receipt.finish_argument_tasks(self.argument, earlier);
        self.checks.end = receipt.checks.len();
        self.branches.end = receipt.branches.len();
        receipt.argument_evidence.push(self);
    }
}

/// Borrow one argument's complete evidence. The wire ranges stay on the
/// proof so the receipt can still retain checks between and outside arguments.
#[derive(Clone, Copy)]
pub(crate) struct ArgumentView<'a> {
    pub proof: &'a ArgumentEvidence,
    pub checks: &'a [super::Check],
    pub branches: &'a [ReceiptBranch],
}

impl<'a> ArgumentView<'a> {
    pub(super) fn checked_inputs(self) -> impl Iterator<Item = Id> + 'a {
        self.checks
            .iter()
            .flat_map(|check| check.inputs.iter().copied())
    }

    /// The caller still resolves these records at the receipt's own evidence head.
    #[cfg(feature = "cli")]
    pub(crate) fn warrant_records(self) -> impl Iterator<Item = Id> + 'a {
        let sources = self.proof.sources.iter().flat_map(|s| [s.record, s.source]);
        let reviews = self
            .proof
            .reviews
            .iter()
            .flat_map(|r| [r.profile, r.review]);
        std::iter::once(self.proof.argument)
            .chain(sources)
            .chain(self.checked_inputs())
            .chain(reviews)
            .filter(|id| id.is_record())
    }

    fn check_unconditional(self) -> Result<()> {
        if let Some(side @ (Standing::Supported | Standing::Refuted)) = self.proof.result {
            ensure!(
                self.branches
                    .iter()
                    .filter_map(ReceiptBranch::standing)
                    .all(|s| s == side),
                "recorded argument depends on a branch; reassess before reusing its verdict"
            );
        }
        Ok(())
    }

    /// The delegated case votes. An accompanying score only describes the measurement.
    pub(super) fn conditions(self) -> impl Iterator<Item = (Id, &'a ReceiptBranch)> {
        self.branches
            .iter()
            .filter_map(move |branch| match (self.proof.basis, branch) {
                (Some(Delegated), ReceiptBranch::Score { result: None, .. }) => None,
                _ => Some((branch.condition()?, branch)),
            })
    }

    /// Each score retains its original branch, including a disclosure
    /// that cannot be accepted by another assessment through delegation.
    pub(super) fn scores(self) -> impl Iterator<Item = (&'a ReceiptBranch, super::Status)> {
        self.branches.iter().filter_map(|b| Some((b, b.score()?)))
    }

    pub(crate) fn score(self) -> super::Status {
        // Conflicting measurements cannot be resolved by taking the first.
        use super::Status::*;
        self.scores()
            .map(|(_, score)| score)
            .reduce(|a, b| if a == b { a } else { Unknown })
            .unwrap_or(NotApplicable)
    }

    pub(super) fn has_score(self) -> bool {
        self.scores().next().is_some()
    }
}

/// A selected case can still depend on another argument's unresolved alternatives.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CaseWarrant {
    pub(crate) result: Standing,
    pub(super) conditional_result: Option<Standing>,
}

impl CaseWarrant {
    pub(super) const OPEN: Self = Self::unconditional(Standing::Unresolved);

    /// Score-only calculations never cast a vote, even for one condition.
    pub(super) fn attribution(self, score_only: bool) -> (Option<Standing>, Option<Standing>) {
        if score_only {
            (None, None)
        } else {
            (Some(self.result), self.conditional_result)
        }
    }

    const fn unconditional(result: Standing) -> Self {
        Self {
            result,
            conditional_result: None,
        }
    }

    pub(super) fn review(accepted: bool, polarity: &str) -> Self {
        Self::unconditional(match (accepted, polarity) {
            (false, _) => Standing::Unresolved,
            (true, "pro") => Standing::Supported,
            (true, _) => Standing::Refuted,
        })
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
    fn count(&mut self, warrant: CaseWarrant, delta: isize) {
        use Standing::{Contested, Refuted, Supported, Unresolved};
        let possible = warrant
            .result
            .combine_evidence(warrant.conditional_result.unwrap_or(Unresolved));
        self.pro += delta * isize::from(matches!(possible, Supported | Contested));
        self.con += delta * isize::from(matches!(possible, Refuted | Contested));
        self.open += delta * isize::from(warrant.result == Unresolved);
        self.decided += delta * isize::from(warrant.result != Unresolved);
    }

    pub(crate) fn include(&mut self, result: Standing) {
        self.count(CaseWarrant::unconditional(result), 1);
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
            CaseWarrant::unconditional(result)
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
    pub(crate) fn arguments(&self) -> impl Iterator<Item = Result<ArgumentView<'_>>> {
        self.argument_evidence
            .iter()
            .map(|proof| proof.in_receipt(self))
    }

    /// Walk checks in wire order after range validation. Gaps, including
    /// leading and trailing checks, are evidence about the entire receipt.
    #[cfg(feature = "cli")]
    pub(crate) fn attributed_checks(
        &self,
    ) -> impl Iterator<Item = (Option<&ArgumentEvidence>, &super::Check)> {
        let mut arguments = self.argument_evidence.iter().peekable();
        self.checks.iter().enumerate().map(move |(i, check)| {
            while arguments.next_if(|a| a.checks.end <= i).is_some() {}
            (
                arguments.peek().copied().filter(|a| a.checks.contains(&i)),
                check,
            )
        })
    }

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
            all.count(arg.warrant(), 1);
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
        for view in self.arguments() {
            let view = view?;
            view.check_unconditional()?;
            let arg = view.proof;
            let ordinary = arg.warrant();
            missing_attribution |= arg.case_attribution_missing && !arg.is_open();
            if missing_attribution {
                continue;
            }
            let mut seen = BTreeSet::new();
            for (id, branch) in view.conditions() {
                ensure!(seen.insert(id), "ambiguous condition within one argument");
                let counts = cases.entry(id).or_insert(all);
                counts.count(ordinary, -1);
                counts.count(arg.branch_warrant(branch)?, 1);
            }
            if arg.basis == Some(Delegated)
                && seen.is_empty()
                && !arg.unconditional_delegated_conflict
                && (ordinary.result == Standing::Contested || ordinary.conditional_result.is_some())
            {
                bail!("delegated aggregate lacks case attribution");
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
        ensure!(self.judgment.is_none(), Problem::TypedJudgment);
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
        self.warrants().case_warrant().conditional_result
    }

    /// A stored claim-level warrant can be reused only with the scope its branches establish.
    pub(crate) fn check_branch_warrants(&self) -> Result<()> {
        self.arguments()
            .try_for_each(|view| view?.check_unconditional())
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
                && arg.in_receipt(self).is_ok_and(ArgumentView::has_score)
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

#[derive(Debug, thiserror::Error)]
#[error("unknown predicate or scientific evaluator")]
pub(super) struct MissingMethodBinding;

impl EvaluationContext<'_, '_> {
    /// Apply the same scientific bindings when computing a warrant and when
    /// relying on a native computation preserved inside a signed assessment.
    pub(super) fn check_claim_bindings(&self, method: Method, argument: &Document) -> Result<()> {
        let claim = &self.claim;
        ensure!(
            method != Method::Custom || argument.uses_program(),
            MissingMethodBinding
        );
        for &role in method.operands() {
            check_operand(claim, argument, role)?;
        }
        if claim.has_role(CHECKER_ROLE) {
            ensure!(method == Method::Custom, Problem::Incompatible);
        }
        let predicate = claim.builtin_predicate();
        if claim.has_science_rule()
            || claim.has_role(GOAL_TYPE_ROLE)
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
                    && !claim.has_role(GOAL_TYPE_ROLE)
                    && matches!(
                        method,
                        Method::DefinedRule | Method::ReviewedWarrant | Method::Delegated
                    ),
                Problem::Incompatible
            );
        }
        if method == Method::CertifiedHull {
            let projection = self.doc(argument.one(PROJECTION)?, Kind::Projection)?;
            ensure!(
                MeasurementUse::from_reading(projection).required()?
                    == MeasurementUse::coordinates(claim).required()?,
                "certified measurement event or mode differs from the claim"
            );
        }
        Ok(())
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
        let claim = self.query.target;
        // Resolve each citing record once. Its edge carries the original
        // access policy, private locator and correction scope.
        let mut inputs = BTreeSet::new();
        let docs = self.evidence.inventory;
        let mut witnesses = BTreeMap::<Id, IdSet>::new();
        for edge in receipt.links("source-witness") {
            let source = edge.qualifier.parse().context("invalid source witness")?;
            witnesses.entry(edge.target).or_default().insert(source);
        }
        for (record, wanted) in witnesses {
            let doc = docs
                .documents
                .get(&record)
                .context("source witness unavailable")?;
            let eligible: BTreeSet<_> = if doc.kind == Kind::Assessment {
                signed_source_targets(doc, [claim, self.query.policy], docs).collect()
            } else {
                let projection = doc.argument_method() == Some(Method::CertifiedHull);
                doc.inputs
                    .iter()
                    .filter_map(|edge| {
                        let source = edge.target;
                        (projection && edge.role == PROJECTION
                            || computed.contains(&SourceUse { record, source }))
                        .then_some(source)
                    })
                    .collect()
            };
            for source in wanted {
                ensure!(
                    eligible.contains(&source),
                    "source witness does not bind a source"
                );
                ensure!(
                    source != claim && source != self.query.policy,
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
