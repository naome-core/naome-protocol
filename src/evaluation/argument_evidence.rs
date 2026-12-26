//! The part of a receipt attributable to one submitted argument.
use super::{
    EvaluationContext, MeasurementCoordinates, Receipt, Standing, WarrantReview,
    finite_sets::Proposition,
};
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
    rc::Rc,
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

/// Recognition is exact. Unregistered names are retained in the evidence,
/// but never acquire a native evaluator, operand rule or warrant basis.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    DefinedRule,
    SimultaneousBounds,
    CertifiedHull,
    SignedTests,
    ReviewedWarrant,
    TypedOutcome,
    Delegated,
    RecordedDifference,
    LeastZero,
    DomainInclusion,
    SourceIndependence,
    SampleDescription,
    SurveyIdentification,
    UnitGridMap,
    Unregistered,
}

type Registration = (&'static str, Method, WarrantBasis, &'static [&'static str]);

// Only operands consumed by this warrant can be matched against a claim binding.
const METHODS: &[Registration] = &[
    (
        crate::science::METHOD,
        Method::DefinedRule,
        Computed,
        &[crate::science::RULE_ROLE, "input"],
    ),
    (
        "simultaneous-bounds",
        Method::SimultaneousBounds,
        Computed,
        &[
            "plan",
            "release",
            "calibration",
            "guarantee",
            "reading",
            "stability",
        ],
    ),
    (
        "certified-hull",
        Method::CertifiedHull,
        Attested,
        &["projection"],
    ),
    ("signed-tests", Method::SignedTests, Attested, &["test"]),
    (
        super::reviewed_warrant::METHOD,
        Method::ReviewedWarrant,
        Reviewed,
        &["warrant-profile", "review"],
    ),
    (
        "typed-outcome",
        Method::TypedOutcome,
        Attested,
        &["outcome"],
    ),
    ("delegated", Method::Delegated, Delegated, &["receipt"]),
    (
        "recorded-difference",
        Method::RecordedDifference,
        Computed,
        &["reading"],
    ),
    ("least-zero", Method::LeastZero, Computed, &["proof"]),
    (
        "domain-inclusion",
        Method::DomainInclusion,
        Computed,
        &["restricted"],
    ),
    (
        "source-independence",
        Method::SourceIndependence,
        Computed,
        &["transcription"],
    ),
    (
        "sample-description",
        Method::SampleDescription,
        Computed,
        &["response"],
    ),
    (
        "survey-identification",
        Method::SurveyIdentification,
        Computed,
        &["response", "comparison"],
    ),
    (
        "unit-grid-map",
        Method::UnitGridMap,
        Computed,
        &["source-profile", "target-profile", "trace"],
    ),
];

fn registered_method(name: &str) -> Option<&'static Registration> {
    METHODS.iter().find(|(registered, ..)| *registered == name)
}

impl Method {
    pub(super) fn identify(name: &str) -> Self {
        registered_method(name).map_or(Self::Unregistered, |&(_, method, ..)| method)
    }

    fn registration(self) -> Option<&'static Registration> {
        METHODS.iter().find(|(_, method, ..)| *method == self)
    }
}

impl Document {
    fn argument_method_name(&self) -> Option<&str> {
        if self.kind != Kind::Argument {
            return None;
        }
        self.fields.get("method")?.as_str()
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

pub(super) fn check_claim_operands(
    method: Method,
    claim: &Document,
    argument: &Document,
) -> Result<()> {
    fn bindings<'a>(doc: &'a Document, role: &str) -> BTreeSet<(Id, &'a str)> {
        doc.inputs
            .iter()
            .filter(|edge| edge.role == role)
            .map(|edge| (edge.target, edge.qualifier.as_str()))
            .collect()
    }
    if let Some(&(_, _, _, roles)) = method.registration() {
        for &role in roles {
            if claim.roles(role).next().is_some() {
                ensure!(
                    bindings(claim, role) == bindings(argument, role),
                    "argument {role} differs from the claim"
                );
            }
        }
    }
    Ok(())
}

#[cfg(feature = "cli")]
pub(crate) fn argument_methods() -> impl Iterator<Item = &'static str> {
    METHODS.iter().map(|&(name, ..)| name)
}

/// Read the citing record at the pinned head to recover the exact edge and its locator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SourceUse {
    pub record: Id,
    pub source: Id,
}

#[derive(PartialEq, Debug, Serialize, Deserialize)]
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
    pub target_cases_checked: bool,
    /// Half-open ranges into the receipt's ordered checks and branches.
    pub checks: Range<usize>,
    pub branches: Range<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reviews: Vec<WarrantReview>,
}

fn signed_source_targets<'a>(
    document: &'a Document,
    excluded: [Id; 2],
    inventory: &'a super::ReadInventory,
) -> impl Iterator<Item = Id> + 'a {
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
    let profiles: Vec<_> = document.roles("warrant-profile").collect();
    document.roles("source-input").filter(move |id| {
        !context.contains(id)
            && profiles.iter().all(|profile| {
                inventory.documents.contains_key(profile)
                    && !inventory
                        .review_alternatives
                        .get(profile)
                        .is_some_and(|cases| cases.contains(id))
            })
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
        let basis = method
            .and_then(registered_method)
            .map(|&(_, _, basis, _)| basis);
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
            target_cases_checked: false,
            checks: receipt.checks.len()..receipt.checks.len(),
            branches: receipt.branches.len()..receipt.branches.len(),
            reviews: Vec::new(),
        }
    }

    pub(super) fn record_alternatives(&mut self, alternatives: &[Standing]) {
        let warrant = CaseWarrant::from_alternatives(alternatives);
        self.result = Some(warrant.result);
        self.conditional_result = warrant.conditional_result;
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

    pub(super) fn branch_warrant(&self, branch: &super::ReceiptBranch) -> Result<CaseWarrant> {
        use Standing::{Refuted, Supported, Unresolved};
        // Diagnostic branches from a failed warrant cannot supply evidence.
        if self.result.unwrap_or(Unresolved) == Unresolved && self.conditional_result.is_none() {
            return Ok(CaseWarrant {
                result: Unresolved,
                conditional_result: None,
            });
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
        let sources: Vec<_> =
            signed_source_targets(document, [view.policy_id, self.argument], view.inventory)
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
pub(super) struct CaseWarrant {
    pub(super) result: Standing,
    pub(super) conditional_result: Option<Standing>,
}

impl CaseWarrant {
    fn from_alternatives(alternatives: &[Standing]) -> Self {
        use Standing::{Refuted, Supported, Unresolved};
        let observed = alternatives
            .iter()
            .copied()
            .fold(Unresolved, Standing::combine_evidence);
        if matches!(observed, Supported | Refuted) && alternatives.contains(&Unresolved) {
            Self {
                result: Unresolved,
                conditional_result: Some(observed),
            }
        } else {
            Self {
                result: observed,
                conditional_result: None,
            }
        }
    }
}

/// Counts allow an argument's ordinary contribution to be replaced in every case it covers.
#[derive(Clone, Copy, Default)]
struct ClaimWarrants {
    pro: isize,
    con: isize,
    possible_pro: isize,
    possible_con: isize,
}

impl ClaimWarrants {
    fn count(&mut self, standing: Standing, conditional: Option<Standing>, delta: isize) {
        use Standing::{Contested, Refuted, Supported, Unresolved};
        let possible = standing.combine_evidence(conditional.unwrap_or(Unresolved));
        self.pro += delta * isize::from(matches!(standing, Supported | Contested));
        self.con += delta * isize::from(matches!(standing, Refuted | Contested));
        self.possible_pro += delta * isize::from(matches!(possible, Supported | Contested));
        self.possible_con += delta * isize::from(matches!(possible, Refuted | Contested));
    }

    fn case_warrant(self) -> CaseWarrant {
        let result = self.standing();
        let conditional_result = match (result, self.possible_pro > 0, self.possible_con > 0) {
            (Standing::Unresolved, true, false) => Some(Standing::Supported),
            (Standing::Unresolved, false, true) => Some(Standing::Refuted),
            _ => None,
        };
        CaseWarrant {
            result,
            conditional_result,
        }
    }

    fn standing(self) -> Standing {
        if self.possible_pro > 0 && self.possible_con > 0 {
            Standing::Contested
        } else if self.pro > 0 {
            Standing::Supported
        } else if self.con > 0 {
            Standing::Refuted
        } else {
            Standing::Unresolved
        }
    }
}

impl Receipt {
    /// Checks can also belong to the whole receipt. Each scientific branch belongs to one argument.
    pub(crate) fn validate_argument_ranges(&self) -> Result<()> {
        let mut previous_check_end = 0;
        let mut claimed = vec![false; self.branches.len()];
        for argument in &self.argument_evidence {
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

    fn warrants(&self) -> ClaimWarrants {
        let mut all = ClaimWarrants::default();
        for arg in &self.argument_evidence {
            all.count(
                arg.result.unwrap_or(Standing::Unresolved),
                arg.conditional_result,
                1,
            );
        }
        all
    }

    /// Evaluate every named case once. Delegation and labels use the same projection.
    pub(super) fn case_warrants(&self) -> Result<Option<BTreeMap<Id, CaseWarrant>>> {
        if self.argument_evidence.is_empty() && !self.branches.is_empty() {
            return Ok(None);
        }
        let all = self.warrants();
        let mut cases = BTreeMap::new();
        let mut missing_attribution = false;
        for arg in &self.argument_evidence {
            let branches = self
                .branches
                .get(arg.branches.clone())
                .context("invalid argument branch range")?;
            arg.check_unconditional_branches(branches)?;
            let ordinary = arg.result.unwrap_or(Standing::Unresolved);
            missing_attribution |= arg.case_attribution_missing
                && (ordinary != Standing::Unresolved || arg.conditional_result.is_some());
            if missing_attribution {
                continue;
            }
            let mut seen = BTreeSet::new();
            for branch in branches {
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

    pub(crate) fn claim_standing(&self, condition: Option<Id>) -> Result<Standing> {
        match condition {
            Some(id) => self
                .case_warrants()?
                .context("receipt lacks case attribution; reassess before selecting a condition")?
                .get(&id)
                .map(|case| case.result)
                .context("unknown branch condition"),
            None => Ok(self.warrants().standing()),
        }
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

    pub(super) fn delegated_standings(
        standing: Standing,
        transcript: Option<&Self>,
    ) -> Vec<Standing> {
        let mut outcomes = vec![standing];
        outcomes.extend(transcript.and_then(Self::conditional_side));
        outcomes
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
    /// Permissions and availability have already been checked on the full
    /// graph. Revisit only that bounded graph, preserving every active route
    /// to a source also mentioned in the history of a definition.
    pub(super) fn retain_rule_premises(
        &self,
        root: Id,
        all: &mut crate::store::Closure,
    ) -> Result<()> {
        if !all.frontier.is_empty()
            || !all
                .visited
                .iter()
                .filter_map(|id| self.inventory.documents.get(id))
                .any(|d| d.inputs.iter().any(|e| d.definition_history(e)))
        {
            return Ok(());
        }
        let mut active = BTreeSet::new();
        let mut pending = vec![root];
        while let Some(id) = pending.pop() {
            if !active.insert(id) || !id.is_record() {
                continue;
            }
            ensure!(all.visited.contains(&id), "incomplete definition history");
            let record = crate::wire::Record::decode(&self.horizon.resolve(id)?.0)?;
            pending.extend([record.access, record.profile]);
            if let Some(doc) = self.inventory.documents.get(&id) {
                pending.extend(
                    doc.inputs
                        .iter()
                        .filter(|e| !doc.definition_history(e))
                        .map(|e| e.target),
                );
            } else {
                pending.extend(record.inputs());
            }
        }
        all.visited = active;
        Ok(())
    }

    /// Apply the same scientific bindings when computing a warrant and when
    /// relying on a native computation preserved inside a signed assessment.
    pub(super) fn check_claim_bindings(
        &self,
        method: Method,
        claim: &Document,
        argument: &Document,
    ) -> Result<Option<Proposition>> {
        check_claim_operands(method, claim, argument)?;
        ensure!(
            claim.has_science_rule() == (method == Method::DefinedRule),
            "a defined proposition requires its exact rule"
        );
        let predicate = claim.builtin_predicate();
        if predicate == Some("raw-change-above") {
            super::science::RawChange::from_claim(claim)?
                .check_statement(claim, |id| self.doc(id, Kind::Question))?;
        }
        let finite_set = matches!(predicate, Some("least-element" | "covers-domain"))
            .then(|| Proposition::checked_claim(claim))
            .transpose()?;
        if predicate == Some("training-target") {
            let proposition = super::typed_outcome::OutcomeClaim::checked(claim)?;
            if method == Method::TypedOutcome {
                let outcome = self.doc(argument.one("outcome")?, Kind::Occurrence)?;
                ensure!(
                    super::correction::MeasurementUse::from_reading(outcome)
                        .matches_declared_coordinates(claim),
                    "typed outcome differs in event or mode"
                );
                if proposition.binds_target() {
                    let profile = self.doc(claim.one("target-profile")?, Kind::Profile)?;
                    proposition.check_value(
                        &crate::training_target::AttestedTarget::from_occurrence(profile, outcome)?,
                    )?;
                }
            }
        }
        let agrees = |field: &str, source: &Document| {
            claim
                .fields
                .get(field)
                .is_none_or(|value| source.fields.get(field) == Some(value))
        };
        match method {
            Method::RecordedDifference => {
                let reading = self.doc(argument.one("reading")?, Kind::Occurrence)?;
                ensure!(
                    ["gauge", "mode", "event"]
                        .iter()
                        .all(|field| agrees(field, reading)),
                    "reading outside scope"
                );
            }
            Method::SimultaneousBounds => {
                let cal = self.doc(argument.one("calibration")?, Kind::Calibration)?;
                let coordinates = MeasurementCoordinates::parse(
                    cal.fields.get("mode"),
                    argument.fields.get("event"),
                )?;
                let plan = self.doc(argument.one("plan")?, Kind::Plan)?;
                ensure!(
                    coordinates.agrees_with(plan) && coordinates.agrees_with(argument),
                    "measurement event or mode differs from the plan or argument"
                );
                let stability = self.doc(argument.one("stability")?, Kind::Occurrence)?;
                ensure!(
                    coordinates.agrees_with(stability),
                    "stability evidence outside the measured event or mode"
                );
                ensure!(
                    coordinates.agrees_with(claim),
                    "measurement event or mode differs from the claim"
                );
            }
            Method::CertifiedHull => {
                let projection = self.doc(argument.one("projection")?, Kind::Projection)?;
                let disclosed = MeasurementCoordinates::parse(
                    projection.fields.get("mode"),
                    projection.fields.get("event"),
                )?;
                let requested = MeasurementCoordinates::parse(
                    claim.fields.get("mode"),
                    claim.fields.get("event"),
                )?;
                ensure!(
                    disclosed == requested,
                    "certified measurement event or mode differs from the claim"
                );
            }
            Method::UnitGridMap => {
                let source = self.doc(argument.one("source-profile")?, Kind::Profile)?;
                let target = self.doc(argument.one("target-profile")?, Kind::Profile)?;
                let frame: String = source.field("reference_frame")?;
                ensure!(
                    !frame.trim().is_empty() && target.field::<String>("reference_frame")? == frame,
                    "profile reference frame mismatch"
                );
            }
            _ => {}
        }
        Ok(finite_set)
    }

    fn verify_computed_rule(
        &self,
        method: Method,
        claim: &Document,
        argument: &Document,
        finite_set: Option<Proposition>,
        id: Id,
        remaining: &mut usize,
    ) -> Result<Option<CheckedWarrant>> {
        let mut out = Receipt::default();
        let mut proof = ArgumentEvidence::new(id, Some(argument), false, &out);
        if proof.basis != Some(Computed) {
            return Ok(None);
        }
        if method == Method::SimultaneousBounds {
            *remaining = remaining
                .checked_sub(1)
                .context("scientific verification budget exhausted")?;
            let alternatives = self
                .measurement(
                    claim,
                    argument,
                    &mut out,
                    &mut Default::default(),
                    &mut Default::default(),
                )
                .context("reassess the recorded measurement under the recipient policy")?;
            let warrant = CaseWarrant::from_alternatives(&alternatives);
            return Ok(Some(CheckedWarrant {
                standing: warrant.result,
                conditional: warrant.conditional_result,
                branches: CheckedBranches::Measurement(out.branches),
            }));
        }
        let read = |input| {
            *remaining = remaining
                .checked_sub(1)
                .context("scientific verification budget exhausted")?;
            self.inventory
                .documents
                .get(&input)
                .context("missing scientific input")
        };
        super::science::evaluate(
            method, claim, argument, finite_set, read, &mut out, &mut proof,
        )
        .map(|standing| {
            Some(CheckedWarrant {
                standing,
                conditional: None,
                branches: CheckedBranches::Aggregate,
            })
        })
        .context("reassess the recorded scientific warrant")
    }

    /// A historical signature attests to the recorded decision. Reuse of a native
    /// computation also requires the current rule to establish the same result.
    pub(super) fn check_forwarded_bindings(
        &self,
        claim_id: Id,
        claim: &Document,
        receipt: &Receipt,
    ) -> Result<()> {
        let mut verified = BTreeMap::new();
        let mut nested_warrants = BTreeMap::new();
        let mut remaining = self.argument_budget;
        let mut pending = Vec::new();
        let mut inspect = |transcript: &Receipt, pending: &mut Vec<Receipt>| -> Result<()> {
            for evidence in &transcript.argument_evidence {
                if evidence.result.unwrap_or(Standing::Unresolved) == Standing::Unresolved
                    && evidence.conditional_result.is_none()
                {
                    continue;
                }
                let verified = match verified.entry(evidence.argument) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        let arg = self.doc(evidence.argument, Kind::Argument)?;
                        ensure!(
                            arg.one("claim")? == claim_id
                                && arg.subject == claim.subject
                                && arg.scope == claim.scope,
                            "recorded argument targets another claim; reassess"
                        );
                        let method = arg.require_argument_method()?;
                        let verdict = if method == Method::Delegated {
                            let (id, nested) = self.delegated_assessment(claim, arg)?;
                            let warrant = match nested_warrants.entry(id) {
                                std::collections::btree_map::Entry::Occupied(entry) => {
                                    entry.into_mut()
                                }
                                std::collections::btree_map::Entry::Vacant(entry) => {
                                    let transcript = super::replay::delegated_transcript(nested)?;
                                    let standing = nested.field("result")?;
                                    let outcomes =
                                        Receipt::delegated_standings(standing, transcript.as_ref());
                                    let warrant = CaseWarrant::from_alternatives(&outcomes);
                                    let cases =
                                        DelegatedCases::project(standing, transcript.as_ref())?;
                                    pending.extend(transcript);
                                    entry.insert(Rc::new(CheckedWarrant {
                                        standing: warrant.result,
                                        conditional: warrant.conditional_result,
                                        branches: CheckedBranches::Delegated(cases),
                                    }))
                                }
                            };
                            Some(Rc::clone(warrant))
                        } else {
                            let finite_set = self.check_claim_bindings(method, claim, arg)?;
                            self.verify_computed_rule(
                                method,
                                claim,
                                arg,
                                finite_set,
                                evidence.argument,
                                &mut remaining,
                            )?
                            .map(Rc::new)
                        };
                        entry.insert(verdict)
                    }
                };
                if let Some(computation) = verified {
                    ensure!(
                        evidence.result == Some(computation.standing)
                            && evidence.conditional_result == computation.conditional,
                        "recorded warrant differs from the checked evidence; reassess"
                    );
                    let branches = transcript
                        .branches
                        .get(evidence.branches.clone())
                        .context("invalid argument branch range")?;
                    match &computation.branches {
                        CheckedBranches::Aggregate => {}
                        CheckedBranches::Measurement(expected) => ensure!(
                            branches == expected,
                            "recorded calibration branches differ under the recipient policy; reassess"
                        ),
                        CheckedBranches::Delegated(expected) => {
                            expected.check(evidence, branches)?
                        }
                    }
                }
            }
            Ok(())
        };
        inspect(receipt, &mut pending)?;
        while let Some(transcript) = pending.pop() {
            inspect(&transcript, &mut pending)?;
        }
        Ok(())
    }

    pub(super) fn delegated_assessment(
        &self,
        claim: &Document,
        argument: &Document,
    ) -> Result<(Id, &Document)> {
        let id = argument.one("receipt")?;
        let receipt = self.doc(id, Kind::Assessment)?;
        ensure!(
            receipt.subject == claim.subject
                && receipt.scope == claim.scope
                && receipt.one("claim")? == argument.one("claim")?
                && receipt.field::<String>("predicate")? == claim.field::<String>("predicate")?,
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
                signed_source_targets(witness, [claim, self.policy_id], self.inventory).collect()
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

struct CheckedWarrant {
    standing: Standing,
    conditional: Option<Standing>,
    branches: CheckedBranches,
}

enum CheckedBranches {
    Aggregate,
    Measurement(Vec<super::ReceiptBranch>),
    Delegated(DelegatedCases),
}

/// The named alternatives a delegation can carry from its source assessment.
pub(super) struct DelegatedCases {
    pub(super) cases: Option<BTreeMap<Id, CaseWarrant>>,
    pub(super) unconditional_conflict: bool,
}

impl DelegatedCases {
    pub(super) fn project(standing: Standing, transcript: Option<&Receipt>) -> Result<Self> {
        let cases = match transcript {
            Some(receipt) if receipt.horizon_complete => receipt.case_warrants()?,
            None if standing == Standing::Contested => None,
            _ => Some(BTreeMap::new()),
        };
        let unconditional_conflict = standing == Standing::Contested
            && cases.as_ref().is_some_and(BTreeMap::is_empty)
            && transcript.is_some_and(|receipt| {
                receipt.horizon_complete && !receipt.argument_evidence.is_empty()
            });
        Ok(Self {
            cases,
            unconditional_conflict,
        })
    }

    fn check(&self, evidence: &ArgumentEvidence, branches: &[super::ReceiptBranch]) -> Result<()> {
        let mut recorded = BTreeMap::new();
        for branch in branches {
            match branch {
                super::ReceiptBranch::Target { .. } => continue,
                super::ReceiptBranch::Delegated { condition, .. } => {
                    let warrant = evidence.branch_warrant(branch)?;
                    ensure!(
                        recorded.insert(*condition, warrant).is_none(),
                        "duplicate delegated condition"
                    );
                }
                _ => anyhow::bail!("unexpected branch in a delegated warrant; reassess"),
            }
        }
        ensure!(
            evidence.case_attribution_missing == self.cases.is_none()
                && evidence.unconditional_delegated_conflict == self.unconditional_conflict
                && self
                    .cases
                    .as_ref()
                    .map_or(recorded.is_empty(), |cases| cases == &recorded),
            "recorded delegated cases differ from the linked assessment; reassess"
        );
        Ok(())
    }
}
