mod argument_evidence;
mod branch;
pub use branch::{MeasurementInterval, ReceiptBranch};
pub(crate) mod calibration_identity;
pub(crate) mod correction;
mod coverage_session;
pub use coverage_session::{AssessmentSession, NoticeScanWork};
pub(crate) mod dependency_correction;
mod impact;
mod inventory;
#[cfg(test)]
#[path = "../tests/internal/manifest.rs"]
mod manifest_tests;
mod measurement;
pub(crate) mod notice_coverage;
mod open_tasks;
mod query;
pub use query::{
    AssessmentLimitExceeded, DuplicateArgument, DuplicateQueryReference, Query, SelectedArguments,
};
pub(crate) use query::{QueryInput, validate_limits};
mod outcomes;
mod question;
mod replay;
mod reviewed_warrant;

mod science;
use crate::science::IntervalTest;
#[cfg(feature = "cli")]
pub(crate) use argument_evidence::ARGUMENT_METHODS;
pub use argument_evidence::{ArgumentEvidence, SourceUse, WarrantBasis};
pub(crate) use argument_evidence::{Method, check_operand};
use calibration_identity::CalibrationIdentities;
use correction::{MeasurementUse, Notice, WithdrawalApplicability, WithdrawalChecks};
use dependency_correction::{
    AdmittedCorrection, CorrectionImpact, DependencyCorrection, admitted_corrections,
    correction_keys,
};
pub use impact::Impact;
pub use inventory::UnscannedRecords;
pub(crate) use inventory::{EvidenceView, ReadInventory};
pub use open_tasks::{OpenTaskKey, OpenTasks};
pub use question::{
    AssessmentStatus, QuestionCoverageReason, QuestionRecord, QuestionView, ReadStatus,
};
pub use replay::{AssessmentScope, Reassessment, ReassessmentLimits, ReceiptReplay};
pub(crate) use replay::{native_assessment_query, rebuild_receipt};
pub(crate) use reviewed_warrant::ReviewDependencies;
pub use reviewed_warrant::WarrantReview;

pub(crate) const EVALUATOR_ID: &str = "rep-rust-rules";

use crate::{
    profile::{
        Document, Kind, Link, PublicKey, RESEARCH_POLICY, RoleKeys, link, unique_json::UniqueSet,
    },
    store::{Archive, InventoryReader, ReadBudget, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

const WITHDRAWAL_APPLICABILITY: &str = "withdrawal applicability";
const CALIBRATION_IDENTITY_CHECK: &str = "calibration event identity";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Fail,
    Unknown,
    NotApplicable,
}
impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
            Self::NotApplicable => "not_applicable",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    Supported,
    Refuted,
    Unresolved,
    Contested,
}
impl Standing {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Standing::Supported => "supported",
            Standing::Refuted => "refuted",
            Standing::Contested => "contested",
            Standing::Unresolved => "unresolved",
        }
    }

    fn combine_evidence(self, other: Self) -> Self {
        use Standing::*;
        match (self, other) {
            (Contested, _) | (_, Contested) | (Supported, Refuted) | (Refuted, Supported) => {
                Contested
            }
            (Unresolved, result) | (result, Unresolved) => result,
            (Supported, Supported) => Supported,
            (Refuted, Refuted) => Refuted,
        }
    }
}
pub fn default_byte_limit() -> usize {
    64 * 1024 * 1024
}
pub const MAX_EVALUATION_STEPS: usize = 100_000;
pub const MAX_EVALUATION_BYTE_LIMIT: usize = 128 * 1024 * 1024;

pub(crate) fn validate_query(query: &Query) -> Result<()> {
    validate_limits(query.budget, query.byte_limit)?;
    for (field, ids) in [
        ("previous_receipts", &query.previous_receipts),
        ("required_notices", &query.required_notices),
    ] {
        let mut seen = BTreeSet::new();
        if let Some(&id) = ids.iter().find(|&&id| !seen.insert(id)) {
            return Err(DuplicateQueryReference { field, id }.into());
        }
    }
    Ok(())
}
#[derive(PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub test: String,
    pub status: Status,
    pub basis: String,
    pub inputs: Vec<Id>,
}
#[derive(PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub checks: Vec<Check>,
    /// Present only for ordinary claim assessments.
    #[serde(deserialize_with = "Option::deserialize")]
    pub result: Option<Standing>,
    /// The primary result for an explicitly selected judgment method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judgment: Option<crate::science::Judgment>,
    /// Recipient-selected interpretation of the checked arguments, when requested and available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthesis: Option<crate::science::Synthesis>,
    pub horizon_complete: bool,
    pub branches: Vec<ReceiptBranch>,
    pub argument_evidence: Vec<ArgumentEvidence>,
    pub open_tasks: OpenTasks,
    #[serde(deserialize_with = "crate::profile::unique_json::set")]
    pub dependencies: BTreeSet<Id>,
    #[serde(deserialize_with = "crate::profile::unique_json::set")]
    pub visible_notices: BTreeSet<Id>,
    #[serde(deserialize_with = "crate::profile::unique_json::set")]
    pub applicable_notices: BTreeSet<Id>,
    #[serde(deserialize_with = "crate::profile::unique_json::set")]
    pub frontier: BTreeSet<Id>,
    /// First inclusive record in the unexamined suffix at the receipt's pinned horizon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unscanned_records_from: Option<Id>,
    /// Coverage state when the policy delegates classification of absent records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_search: Option<NoticeSearch>,
}
#[derive(PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoticeSearch {
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "classifications")]
    pub classified_records: Option<BTreeMap<Id, Id>>,
    #[serde(deserialize_with = "crate::profile::unique_json::set")]
    pub unresolved_records: BTreeSet<Id>,
}
fn classifications<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<BTreeMap<Id, Id>>, D::Error> {
    #[derive(Deserialize)]
    struct Records(
        #[serde(deserialize_with = "crate::profile::unique_json::named")] BTreeMap<Id, Id>,
    );
    Ok(Option::<Records>::deserialize(input)?.map(|v| v.0))
}

impl Receipt {
    pub(crate) fn notice_scan_complete(&self) -> bool {
        self.unscanned_records_from.is_none()
            && self
                .notice_search
                .as_ref()
                .is_none_or(|search| search.complete && search.unresolved_records.is_empty())
    }

    pub(crate) fn check(&mut self, name: &str, status: Status, basis: &str, ids: &[Id]) {
        self.dependencies.extend(ids);
        self.checks.push(Check {
            test: name.into(),
            status,
            basis: basis.into(),
            inputs: ids.into(),
        });
    }
    pub(crate) fn unknown(&mut self, name: &str, reason: &str, ids: &[Id]) {
        self.check(name, Status::Unknown, reason, ids);
        self.open(
            OpenTaskKey::new("check", None, ids).criterion(None, name),
            reason,
        );
    }
}
pub type Evaluation<'a> = EvaluationContext<'a, 'a>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedTestRule {
    predicate: String,
    polarity: String,
    #[serde(deserialize_with = "crate::profile::unique_json::set")]
    required: BTreeSet<String>,
    #[serde(deserialize_with = "crate::profile::unique_json::set")]
    scientific: BTreeSet<String>,
    exemptions: BTreeMap<String, String>,
    role: String,
}

pub struct EvaluationContext<'a, 'db> {
    keys: std::cell::OnceCell<Result<RoleKeys>>,
    grants: std::cell::OnceCell<Result<std::rc::Rc<crate::science::Grants>>>,
    rules: std::cell::OnceCell<Result<BTreeMap<String, SignedTestRule>>>,
    evidence: EvidenceView<'a, 'db>,
    policy: Document,
    policy_id: Id,
    calibration_identities: CalibrationIdentities,
    input_corrections: Vec<AdmittedCorrection<'a>>,
    argument_budget: usize,
}
impl<'db> EvaluationContext<'_, 'db> {
    fn doc(&self, id: Id, kind: Kind) -> Result<&Document> {
        let d = self
            .evidence
            .inventory
            .documents
            .get(&id)
            .context("missing, opaque or restricted record")?;
        ensure!(d.kind == kind, "wrong input kind");
        Ok(d)
    }
    // Decode each policy interface only on first use in this assessment.
    // Keep typed scientific failures for the receipt's open task and coverage.
    fn policy_part<'a, T>(
        &'a self,
        part: &'a std::cell::OnceCell<Result<T>>,
        read: impl FnOnce(&Document) -> Result<T>,
    ) -> Result<&'a T> {
        part.get_or_init(|| read(&self.policy))
            .as_ref()
            .map_err(
                |error| match error.downcast_ref::<crate::science::Problem>() {
                    Some(problem) => (*problem).into(),
                    None => anyhow::anyhow!("{error}"),
                },
            )
    }

    fn role_keys(&self) -> Result<&RoleKeys> {
        self.policy_part(&self.keys, Document::role_keys)
    }
    fn trusted(&self, role: &str) -> Result<&BTreeSet<PublicKey>> {
        self.role_keys()?
            .get(role)
            .context("no admitted authority for role")
    }

    fn signed(&self, id: Id, scope: &str, role: &str) -> Result<Id> {
        let trusted = self.trusted(role)?;
        self.evidence
            .signature(id, scope, role, trusted)
            .with_context(|| format!("no admissible {role} signature"))
    }
    fn warrant_signature(
        &self,
        original: Id,
        scope: &str,
        role: &str,
        measurement: MeasurementUse<'_>,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
    ) -> Result<Id> {
        let trusted = self.trusted(role)?;
        let evidence = self.evidence;
        let mut candidates = evidence
            .signatures(original, scope, role, trusted)
            .peekable();
        let mut blocked = BTreeSet::new();
        while let Some(signature) = candidates.next() {
            let targets = BTreeSet::from([signature]);
            // Try alternatives without assigning a discarded witness's open tasks to
            // an intact warrant. In the common single-witness case only check it once.
            if candidates.peek().is_some()
                && !matches!(
                    self.challenged(
                        scope,
                        &targets,
                        |_| [measurement],
                        &mut Receipt::default(),
                        &mut WithdrawalChecks::default()
                    ),
                    Ok(false)
                )
            {
                blocked.insert(signature);
                continue;
            }
            if !self.challenged(scope, &targets, |_| [measurement], out, withdrawals)? {
                return Ok(signature);
            }
        }
        if !blocked.is_empty() {
            self.challenged(scope, &blocked, |_| [measurement], out, withdrawals)?;
        }
        anyhow::bail!("no admissible {role} signature")
    }

    fn challenged<'m, M: IntoIterator<Item = MeasurementUse<'m>>>(
        &self,
        scope: &str,
        premises: &BTreeSet<Id>,
        measurement: impl Fn(Id) -> M,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
    ) -> Result<bool> {
        let mut open = false;
        let mut roots = None;
        let mut imports = BTreeMap::new();
        let mut remaining = self.argument_budget;
        for (id, targets) in self.evidence.inventory.matching_notices(premises) {
            let notice = &self.evidence.inventory.documents[&id];
            if notice.scope == scope {
                open |= self.check_notice(id, &targets, scope, &measurement, out, withdrawals)?;
            } else if !DependencyCorrection::is_correction(notice) {
                // A transferred value or relation endpoint remains subject
                // to challenges in its original study.
                let source_scope = notice.scope.as_str();
                let Some(study) = roots
                    .get_or_insert_with(|| self.imported_roots(premises))
                    .get(source_scope)
                else {
                    continue;
                };
                if !imports.contains_key(source_scope) {
                    imports.insert(
                        source_scope,
                        self.imported_premises(premises, study, &mut remaining)?,
                    );
                }
                let source = &imports[source_scope];
                let affected: Vec<_> = targets
                    .into_iter()
                    .filter(|id| source.contains(id))
                    .collect();
                if !affected.is_empty() {
                    open |= self.check_notice(
                        id,
                        &affected,
                        source_scope,
                        |_| [MeasurementUse::default()],
                        out,
                        withdrawals,
                    )?;
                }
            }
        }
        Ok(open)
    }

    fn check_notice<'m, M: IntoIterator<Item = MeasurementUse<'m>>>(
        &self,
        id: Id,
        targets: &[Id],
        scope: &str,
        measurement: impl Fn(Id) -> M,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
    ) -> Result<bool> {
        let n = &self.evidence.inventory.documents[&id];
        let notice = Notice(n);
        if DependencyCorrection::is_correction(n) || !notice.in_scope(scope) {
            return Ok(false);
        }
        let Ok(signature) = self.signed(id, scope, "notice") else {
            out.check(
                "notice authority",
                Status::Fail,
                "no admitted challenge issuer",
                &[id],
            );
            return Ok(false);
        };
        let reason: String = n.field("reason")?;
        ensure!(!reason.is_empty(), "missing notice reason");
        let action: String = n.field("action")?;
        if action == "withdraw" {
            let mut inputs = vec![id, signature];
            inputs.extend_from_slice(targets);
            // One notice can cover several reports with different coordinates.
            // Keep each exclusion for review. A definite match takes priority
            // over an unknown use, which in turn precludes complete exclusion.
            let mut applicability = WithdrawalApplicability::Excluded;
            for &target in targets {
                for usage in measurement(target) {
                    let effect = notice.withdrawal(scope, usage);
                    withdrawals.record(id, target, &effect);
                    if matches!(applicability, WithdrawalApplicability::Excluded)
                        || matches!(effect, WithdrawalApplicability::Applies)
                    {
                        applicability = effect;
                    }
                }
            }
            match applicability {
                WithdrawalApplicability::Applies => {}
                WithdrawalApplicability::Excluded => {
                    out.check(
                        WITHDRAWAL_APPLICABILITY,
                        Status::NotApplicable,
                        "measurement outside the withdrawn mode or event interval",
                        &inputs,
                    );
                    return Ok(false);
                }
                WithdrawalApplicability::Unknown(error) => {
                    out.unknown(WITHDRAWAL_APPLICABILITY, &error.to_string(), &inputs);
                    return Ok(true);
                }
            }
        }
        out.applicable_notices.insert(id);
        out.check("scoped notice", Status::Pass, &reason, &[id, signature]);
        ensure!(
            matches!(action.as_str(), "withdraw" | "challenge" | "replace"),
            "unrecognised notice action"
        );
        out.open_named(
            &format!("notice-{action}"),
            &[id],
            &format!("{action} requires a fresh warrant for the affected argument"),
        );
        Ok(true)
    }
    fn check_freshness(
        &self,
        query: &Query,
        now: u64,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
        fresh_authorities: &mut BTreeSet<String>,
    ) -> Result<bool> {
        let required_notices = &query.required_notices;
        let target = query.target;
        let max_age: u64 = self.policy.field("max_age")?;
        let sources: Vec<String> = self.policy.field("required_sources")?;
        ensure!(!sources.is_empty(), "no current authority named");
        let scope = notice_coverage::FRESHNESS_SCOPE;
        let required: BTreeSet<_> = required_notices
            .iter()
            .copied()
            .filter(|id| {
                self.evidence.inventory.notices.contains(id)
                    && !out.applicable_notices.contains(id)
                    && {
                        let notice = Notice(&self.evidence.inventory.documents[id]);
                        notice.in_scope(scope)
                            && matches!(notice.action(), Some("withdraw" | "replace" | "challenge"))
                    }
            })
            .collect();
        let targets: BTreeSet<_> = required
            .iter()
            .flat_map(|id| self.evidence.inventory.documents[id].roles("target"))
            .collect();
        let evidence = self.evidence;
        let mut eligible = BTreeMap::<Id, BTreeSet<Id>>::new();
        let mut all_fresh = true;
        for source in sources {
            let mut fresh = false;
            let mut rejected = Receipt::default();
            let mut freshness_withdrawals = WithdrawalChecks::default();
            for (&id, d) in &self.evidence.inventory.documents {
                if d.subject == source
                    && notice_coverage::notice_kind(d) == Some(Kind::Occurrence)
                    && let Ok(time) = d.field::<u64>("time")
                    && time <= now
                    && now - time <= max_age
                    && let Ok(h) = d.one("inventory")
                    && (!fresh
                        || targets.contains(&id)
                        || targets.contains(&h)
                        || self
                            .evidence
                            .inventory
                            .attestations(id)
                            .any(|(sig, _)| targets.contains(&sig)))
                    && let Ok(inventory) = self.evidence.horizon.linked_snapshot(h)
                    && inventory.source == source
                    && self.evidence.horizon.covers(&inventory)?
                    && let Ok(admitted) = self.signed(id, scope, "horizon")
                {
                    if !targets.is_empty() {
                        for target in [id, h].into_iter().filter(|id| targets.contains(id)) {
                            eligible
                                .entry(target)
                                .or_default()
                                .extend([id, h, admitted]);
                        }
                        if self
                            .evidence
                            .inventory
                            .attestations(id)
                            .any(|(sig, _)| targets.contains(&sig))
                        {
                            for sig in
                                evidence.signatures(id, scope, "horizon", self.trusted("horizon")?)
                            {
                                if targets.contains(&sig) {
                                    eligible.entry(sig).or_default().extend([id, h, sig]);
                                }
                            }
                        }
                    }
                    if fresh {
                        continue;
                    }
                    let measurement = MeasurementUse::default();
                    if matches!(
                        self.challenged(
                            scope,
                            &BTreeSet::from([id, h]),
                            |_| [measurement],
                            &mut rejected,
                            &mut freshness_withdrawals,
                        ),
                        Ok(false)
                    ) && let Ok(sig) = self.warrant_signature(
                        id,
                        scope,
                        "horizon",
                        measurement,
                        &mut rejected,
                        &mut freshness_withdrawals,
                    ) {
                        out.check(
                            "notice freshness",
                            Status::Pass,
                            "signed, available authority inventory within permitted age",
                            &[id, h, sig],
                        );
                        fresh = true;
                        if targets.is_empty() {
                            break;
                        }
                        continue;
                    }
                    rejected.check(
                        "notice freshness witness",
                        Status::Fail,
                        "an admitted notice leaves this authority inventory without a fresh warrant",
                        &[id, h, admitted],
                    );
                }
            }
            if fresh {
                fresh_authorities.insert(source);
            } else {
                all_fresh = false;
                out.checks.extend(rejected.checks);
                out.dependencies.extend(rejected.dependencies);
                out.applicable_notices.extend(rejected.applicable_notices);
                withdrawals.merge(freshness_withdrawals);
                let reason = format!("required notice authority unavailable or stale: {source}");
                let inputs = [target, self.policy_id];
                out.check("query completeness", Status::Unknown, &reason, &inputs);
                out.open(
                    OpenTaskKey {
                        authority: Some(source),
                        ..OpenTaskKey::new("notice-freshness", None, &inputs)
                    },
                    &reason,
                );
            }
        }
        // A replacement may establish freshness before or after a retired
        // witness in record order. Resolve explicit notices independently.
        let premises = eligible.keys().copied().collect();
        for id in required {
            if out.applicable_notices.contains(&id) {
                continue;
            }
            let targets: Vec<_> = Notice(&self.evidence.inventory.documents[&id])
                .matching_targets(&premises)
                .collect();
            if targets.is_empty() {
                continue;
            }
            let mut trace = Receipt::default();
            self.check_notice(
                id,
                &targets,
                scope,
                |_| [MeasurementUse::default()],
                &mut trace,
                withdrawals,
            )?;
            if trace.applicable_notices.contains(&id) {
                let inputs: BTreeSet<_> = targets
                    .iter()
                    .flat_map(|target| &eligible[target])
                    .copied()
                    .chain([id])
                    .collect();
                trace.check(
                    "required freshness notice applicability",
                    Status::Pass,
                    "notice addresses an otherwise eligible authority inventory",
                    &inputs.into_iter().collect::<Vec<_>>(),
                );
            }
            out.checks.extend(trace.checks);
            out.dependencies.extend(trace.dependencies);
            out.applicable_notices.extend(trace.applicable_notices);
        }
        Ok(all_fresh)
    }

    fn signed_tests(
        &self,
        c: &Document,
        a: &Document,
        out: &mut Receipt,
        proof: &mut ArgumentEvidence,
        withdrawals: &mut WithdrawalChecks,
    ) -> Result<Vec<Standing>> {
        let rules = self.policy_part(&self.rules, |policy| policy.field("rules"))?;
        let name = a.field::<&str>("rule")?;
        let rule = rules.get(name).context("unrecognised warrant")?;
        ensure!(
            rule.predicate == c.field::<&str>("predicate")?
                && !rule.scientific.is_empty()
                && ["pro", "con"].contains(&rule.polarity.as_str()),
            "inapplicable warrant policy"
        );
        let claim = a.one("claim")?;
        let mut outcomes = BTreeMap::new();
        for id in a.roles("test") {
            let d = self.doc(id, Kind::Assessment)?;
            ensure!(
                d.same_context(c) && d.one("claim")? == claim && d.field::<&str>("rule")? == name,
                "delegated test scope mismatch"
            );
            let sig = self.warrant_signature(
                id,
                &d.scope,
                &rule.role,
                MeasurementUse::default(),
                out,
                withdrawals,
            )?;
            let test: &str = d.field("test")?;
            let status: Status = d.field("status")?;
            ensure!(
                outcomes.insert(test, status).is_none(),
                "ambiguous test inputs"
            );
            if status == Status::Pass && rule.scientific.contains(test) {
                let cited = proof.signed_sources(id, d, self);
                if rule.required.contains(test) && cited.is_empty() {
                    proof.uncited_required_tests.insert(test.to_owned());
                }
            }
            out.check(
                test,
                status,
                "accepted signed check under pinned warrant policy",
                &[id, sig],
            );
        }
        let mut complete = true;
        for test in &rule.required {
            match outcomes.get(test.as_str()) {
                Some(Status::Pass) => (),
                Some(Status::NotApplicable)
                    if rule
                        .exemptions
                        .get(test)
                        .is_some_and(|e| outcomes.get(e.as_str()) == Some(&Status::Pass)) => {}
                Some(Status::Fail) => return Ok(vec![]),
                _ => {
                    out.unknown(test, "required check or exemption outstanding", &[claim]);
                    complete = false;
                }
            }
        }
        let applicable = rule
            .scientific
            .iter()
            .any(|test| outcomes.get(test.as_str()) == Some(&Status::Pass));
        if !applicable {
            out.unknown(
                "scientific warrant",
                "no applicable scientific test passed",
                &[claim],
            );
        }
        Ok(if complete && applicable {
            vec![if rule.polarity == "pro" {
                Standing::Supported
            } else {
                Standing::Refuted
            }]
        } else {
            vec![]
        })
    }
    fn warrant(
        &self,
        c: &Document,
        a: &Document,
        proof: &mut ArgumentEvidence,
        assessment: &mut Assessment,
        pending_cases: &BTreeSet<Id>,
        forwarded: Option<dependency_correction::ForwardedCorrections>,
    ) -> Result<Vec<Standing>> {
        let out = &mut assessment.receipt;
        let withdrawals = &mut assessment.withdrawals;
        let id = proof.argument;
        let method = a.require_argument_method()?;
        self.check_claim_bindings(method, c, a)?;
        match method {
            Method::SignedTests => self.signed_tests(c, a, out, proof, withdrawals),
            Method::ReviewedWarrant => {
                self.reviewed_warrant(c, a, proof, assessment, pending_cases)
            }
            Method::CertifiedHull => {
                let p_id = a.one("projection")?;
                let p = self.doc(p_id, Kind::Projection)?;
                let sig = self.warrant_signature(
                    p_id,
                    &p.scope,
                    "projection",
                    MeasurementUse::from_reading(p),
                    out,
                    withdrawals,
                )?;
                ensure!(
                    p.same_context(c)
                        && !p.field::<&str>("unit")?.trim().is_empty()
                        && p.field::<&str>("unit")? == c.field::<&str>("unit")?
                        && crate::projection::registered(c, p),
                    "projection scope or scoring rule mismatch"
                );
                let hull: MeasurementInterval = p.field("hull")?;
                ensure!(hull.0[0] <= hull.0[1], "empty certified hull");
                let compare: crate::science::Comparison = c.field("compare")?;
                ensure!(compare.disclosable(), "unsupported disclosed criterion");
                let score = compare.resolve(c)?.score(hull.0);
                proof.cite(id, p_id);
                out.branches.push(ReceiptBranch::CertifiedHull {
                    hull,
                    score,
                    mode: p.field("mode")?,
                    event: p.field("event")?,
                });
                if c.score_only() {
                    out.check(
                        "certified hull score",
                        score,
                        "verified scoped projection",
                        &[p_id, sig],
                    );
                } else {
                    out.check(
                        "physical warrant",
                        Status::Unknown,
                        "missing joint-bound warrant",
                        &[p_id, sig],
                    );
                    out.open_named(
                        "joint-bound-warrant",
                        &[p_id],
                        "missing joint-bound warrant",
                    );
                }
                Ok(vec![])
            }
            Method::Delegated => {
                let (original, r) = self.delegated_assessment(c, a)?;
                let sig = self.warrant_signature(
                    original,
                    &c.scope,
                    "assessor",
                    MeasurementUse::from_claim(c),
                    out,
                    withdrawals,
                )?;
                let transcript = match forwarded {
                    Some(prior) if prior.receipt == original => Some(prior.transcript),
                    _ => replay::delegated_transcript(r)?,
                };
                out.check(
                    "delegated result",
                    Status::Pass,
                    "accepted signed assessment under local role policy",
                    &[id, original, sig],
                );
                let horizon = r.one("snapshot")?;
                let original_view = self.evidence.horizon.linked_snapshot(horizon)?;
                ensure!(
                    self.evidence.horizon.covers(&original_view)?,
                    "delegated inventory is unavailable"
                );
                let lineage = self.evidence.horizon.explain(
                    &[original],
                    "read",
                    self.evidence.horizon.member_count(),
                    crate::store::EVIDENCE_DEPTH,
                );
                ensure!(
                    lineage.frontier.is_empty(),
                    "delegated dependencies are incomplete"
                );
                if self.calibration_requires_reassessment(
                    c,
                    (original, transcript.as_ref()),
                    &original_view,
                    &lineage,
                    out,
                    withdrawals,
                )? {
                    return Ok(vec![]);
                }
                if self.linked_calibration_requires_reassessment(
                    transcript.as_ref(),
                    original,
                    &lineage.visited,
                    out,
                    &mut assessment.coverage_reasons,
                )? {
                    return Ok(vec![]);
                }
                let computed = if let Some(transcript) = &transcript {
                    if !transcript.horizon_complete {
                        transcript.check_branch_warrants()?;
                    }
                    self.check_forwarded_bindings(
                        r.one("claim")?,
                        c,
                        transcript,
                        &mut assessment.read_budget,
                    )?
                } else {
                    BTreeSet::new()
                };
                // Typed outcomes are checked against these exact witnesses.
                self.delegated_sources(original, r, &original_view, proof, &computed)?;
                let result = r.delegated_standing()?;
                let outcomes = Receipt::delegated_standings(result, transcript.as_ref());
                if transcript.as_ref().is_none_or(|r| r.horizon_complete) {
                    outcomes::DelegatedCases::project(c, result, transcript.as_ref())?
                        .forward(original, proof, out)?;
                } else {
                    ensure!(
                        !c.report_rule()
                            || !matches!(result, Standing::Supported | Standing::Contested),
                        "incomplete signed report"
                    );
                }
                Ok(outcomes)
            }
            Method::Unregistered => anyhow::bail!("unknown predicate or scientific evaluator"),
            Method::DefinedRule => {
                let standing = self.defined_rule(
                    (c, a),
                    proof,
                    out,
                    (withdrawals, &mut assessment.coverage_reasons),
                    &mut assessment.read_budget,
                    None,
                )?;
                if standing.is_empty() {
                    proof.result = None;
                }
                Ok(standing)
            }
        }
    }

    fn linked_calibration_requires_reassessment(
        &self,
        transcript: Option<&Receipt>,
        receipt: Id,
        lineage: &BTreeSet<Id>,
        out: &mut Receipt,
        coverage: &mut AssessmentCoverage,
    ) -> Result<bool> {
        let mut applied = BTreeSet::new();
        if let Some(transcript) = transcript {
            applied.extend(transcript.checks.iter().filter_map(|check| {
                if check.test != CALIBRATION_IDENTITY_CHECK || check.status != Status::Pass {
                    return None;
                }
                check
                    .inputs
                    .first()
                    .copied()
                    .filter(|id| transcript.applicable_notices.contains(id))
            }));
        }
        let evidence = self.evidence;
        // Only measurement arguments in the delegated lineage establish actual use.
        let arguments: Vec<_> = lineage
            .iter()
            .copied()
            .filter(|id| {
                self.evidence
                    .inventory
                    .documents
                    .get(id)
                    .is_some_and(|document| document.kind == Kind::Argument)
            })
            .collect();
        let mut pending = false;
        for &id in &self.evidence.inventory.notices {
            let notice = &self.evidence.inventory.documents[&id];
            if DependencyCorrection::is_correction(notice) {
                continue;
            }
            let uses = self.calibration_identities.affected_uses(
                &evidence,
                id,
                notice,
                arguments.iter().copied(),
                self.evidence.horizon.member_count(),
            )?;
            if !uses.unknown.is_empty() {
                coverage.unresolved_notice.insert(id);
            }
            coverage.include_premises(&uses.evidence);
            let mut frontier = BTreeSet::new();
            let uses = uses.collect_into(&mut frontier);
            let previously_applied = applied.contains(&id);
            let applies = !uses.is_empty();
            if applies {
                out.applicable_notices.insert(id);
            }
            if !frontier.is_empty() || previously_applied != applies {
                out.frontier.extend(frontier);
                let mut inputs = vec![receipt, id];
                inputs.extend(uses);
                out.unknown(
                    "delegated calibration applicability",
                    "delegated receipt requires reassessment of a linked calibration notice",
                    &inputs,
                );
                pending = true;
            }
        }
        Ok(pending)
    }
}
pub fn assess(store: &Archive, s: &Snapshot, q: &Query) -> Result<Receipt> {
    Ok(assess_with_coverage(store, s, q)?.0)
}

/// Evaluate without depositing a receipt and identify the limits encountered in this view.
pub fn assess_with_coverage(
    store: &Archive,
    s: &Snapshot,
    q: &Query,
) -> Result<(Receipt, AssessmentCoverage)> {
    validate_query(q)?;
    store.with_read_view(|| {
        let assessment = assess_with_inventory(store, s, q, &mut ReadInventory::default())?;
        Ok((assessment.receipt, assessment.coverage_reasons))
    })
}

/// Observed coverage gaps in the current evaluation, outside the stored transcript.
/// A budget stop at unscanned_records_from identifies the entire remaining suffix.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct AssessmentCoverage {
    /// Unscanned records, unfinished dependencies or arguments over their step limit.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub step_budget: BTreeSet<Id>,
    /// Evidence dependencies or programs beyond their nesting limit.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub depth_limit: BTreeSet<Id>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub byte_budget: BTreeSet<Id>,
    /// Absent, restricted or opaque records still needed for notice discovery.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub unavailable_record: BTreeSet<Id>,
    /// Query inputs or evidence dependencies unavailable at the requested horizon.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub unavailable_input: BTreeSet<Id>,
    /// Required, directly targeted or linked notices with undetermined applicability.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub unresolved_notice: BTreeSet<Id>,
}

impl AssessmentCoverage {
    fn query_input<T>(&mut self, id: Id, read: Result<T>) -> Result<T> {
        read.inspect_err(|error| {
            if error.is::<crate::store::InventoryBudgetExceeded>() {
                self.byte_budget.insert(id);
            } else {
                self.unavailable_input.insert(id);
            }
        })
    }

    fn include_premises(&mut self, walk: &crate::store::DependencyWalk) {
        self.step_budget.extend(&walk.step_budget);
        self.depth_limit.extend(&walk.depth_limit);
        self.unavailable_input.extend(
            walk.closure
                .frontier
                .keys()
                .filter(|id| !walk.step_budget.contains(id) && !walk.depth_limit.contains(id)),
        );
    }
}

/// A stored assessment and the coverage observed while evaluating it.
#[derive(Serialize)]
pub struct AssessmentReport {
    pub id: Id,
    pub receipt: Receipt,
    pub assessment_scope: AssessmentScope,
    pub coverage_reasons: AssessmentCoverage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice_scan_work: Option<NoticeScanWork>,
}

pub(crate) struct Assessment {
    pub(crate) receipt: Receipt,
    coverage_reasons: AssessmentCoverage,
    pub(crate) withdrawals: WithdrawalChecks,
    read_budget: ReadBudget,
    checked_arguments: BTreeSet<Id>,
    fresh_authorities: BTreeSet<String>,
}

pub(crate) fn assess_with_inventory(
    store: &Archive,
    s: &Snapshot,
    q: &Query,
    inventory: &mut ReadInventory,
) -> Result<Assessment> {
    assess_in(&InventoryReader::materialized(store, s), q, inventory, None)
}

fn assess_in(
    horizon: &InventoryReader<'_>,
    q: &Query,
    inventory: &mut ReadInventory,
    cache: Option<&mut coverage_session::CoverageCache>,
) -> Result<Assessment> {
    let mut assessment = Assessment {
        receipt: Receipt::default(),
        coverage_reasons: AssessmentCoverage::default(),
        withdrawals: WithdrawalChecks::default(),
        read_budget: ReadBudget::new(q.byte_limit),
        checked_arguments: BTreeSet::new(),
        fresh_authorities: BTreeSet::new(),
    };
    let target = horizon.read(q.target);
    let score = target.as_ref().is_ok_and(Document::score_only);
    assessment.receipt.result = if score {
        None
    } else {
        Some(Standing::Unresolved)
    };
    let run = (|| -> Result<()> {
        let policy = assessment
            .coverage_reasons
            .query_input(q.policy, horizon.read(q.policy))?;
        ensure!(
            policy.kind == Kind::Policy && policy.scope == RESEARCH_POLICY,
            "unsupported query policy"
        );
        let primary = policy.roles(crate::science::JUDGMENT_ROLE).next();
        if let Some(derivation) = primary {
            assessment.receipt.result = None;
            assessment.receipt.judgment = Some(crate::science::Judgment::Open { derivation });
        }
        // Even a missing target leaves an admitted primary judgment open.
        // Establish the requested result type before checking that target.
        let c = assessment.coverage_reasons.query_input(q.target, target)?;
        ensure!(c.kind == Kind::Claim, "query target is not a claim");
        ensure!(
            c.fields.get("score_only").is_none_or(|v| v.is_boolean()),
            "invalid score request"
        );
        ensure!(
            !score || primary.is_none(),
            "score-only request cannot issue a judgment"
        );
        let source_required = if policy.fields.contains_key("source_required_for") {
            let UniqueSet(predicates): UniqueSet<String> = policy.field("source_required_for")?;
            ensure!(
                predicates.iter().all(|p| !p.trim().is_empty()),
                "empty source policy predicate"
            );
            predicates.contains(c.field::<&str>("predicate")?)
        } else {
            false
        };
        assessment.receipt.dependencies.extend([q.target, q.policy]);
        let coverage = notice_coverage::trusted_keys(&policy)?;
        inventory.search(horizon, q, &mut assessment, coverage.as_ref(), cache)?;
        for &id in &q.previous_receipts {
            let prior = assessment
                .coverage_reasons
                .query_input(id, horizon.read_bounded(id, &mut assessment.read_budget))?;
            ensure!(
                prior.kind == Kind::Assessment && prior.one("claim")? == q.target,
                "previous receipt covers another target"
            );
        }
        let evidence_view = EvidenceView { horizon, inventory };
        let calibration_identities =
            CalibrationIdentities::admit(&evidence_view, &policy, q.budget)?;
        let input_corrections = admitted_corrections(
            &evidence_view,
            &correction_keys(&policy)?,
            &policy,
            q.budget,
            &assessment.read_budget,
        )?;
        let view = EvaluationContext {
            keys: Default::default(),
            grants: Default::default(),
            rules: Default::default(),
            evidence: evidence_view,
            policy,
            policy_id: q.policy,
            calibration_identities,
            input_corrections,
            argument_budget: q.budget,
        };
        for entry in &view.input_corrections {
            assessment.receipt.check(
                "input correction authority",
                Status::Pass,
                "verified signature for the exact source version and correction scope",
                &[entry.id, entry.signature],
            );
            if let Some((method, ready)) = entry.correction.comparison() {
                assessment.receipt.check(
                    "selector admission",
                    if ready { Status::Pass } else { Status::Unknown },
                    if ready {
                        "admitted correction comparison"
                    } else {
                        "comparison unavailable or not admitted"
                    },
                    &[entry.id, method],
                );
            }
        }
        let mut correction_exclusions: BTreeMap<Id, usize> = BTreeMap::new();
        for &arg in q.arguments.iter() {
            let out = &mut assessment.receipt;
            let earlier_tasks = std::mem::take(&mut out.open_tasks);
            let argument = view.doc(arg, Kind::Argument);
            let (walk, recorded_premises) =
                view.premise_walk(arg, argument.as_ref().ok().copied())?;
            let evidence = &walk.closure;
            out.dependencies.extend(&evidence.visited);
            let mut proof =
                ArgumentEvidence::new(arg, argument.as_ref().ok().copied(), source_required, out);
            if !score {
                proof.result = Some(Standing::Unresolved);
            }
            let premise_walk = recorded_premises.as_ref().unwrap_or(&walk);
            let premises = &premise_walk.closure;
            out.frontier.extend(premises.frontier.keys());
            if !premises.frontier.is_empty() {
                assessment.coverage_reasons.include_premises(premise_walk);
                out.unknown(
                    "argument evidence",
                    "argument has missing or restricted inputs",
                    &[arg],
                );
                out.finish_argument_tasks(arg, earlier_tasks);
                proof.finish(out);
                continue;
            }
            let result = (|| -> Result<Vec<Standing>> {
                let out = &mut assessment.receipt;
                let a = argument?;
                ensure!(
                    a.same_context(&c) && a.one("claim")? == q.target,
                    "argument targets a different claim"
                );
                let mut pending_cases = BTreeSet::new();
                let forwarded = std::cell::OnceCell::new();
                if !view.input_corrections.is_empty() {
                    let alternatives = ReviewDependencies::from_argument(
                        arg,
                        a,
                        &view.evidence.inventory.documents,
                    );
                    let mut pending = false;
                    for entry in &view.input_corrections {
                        let impact = entry
                            .correction
                            .exposure(&evidence_view, &[arg], evidence)?;
                        if impact != CorrectionImpact::Outside
                            && let Some(cases) = &alternatives
                            && entry.review_cases(
                                &evidence_view,
                                cases,
                                evidence,
                                out,
                                &mut assessment.withdrawals,
                                &mut pending_cases,
                            )?
                        {
                            continue;
                        }
                        if impact != CorrectionImpact::Outside
                            && let Some(previous) = forwarded.get_or_init(|| {
                                dependency_correction::ForwardedCorrections::from_argument(&view, a)
                            })
                            && previous.covers(entry, &evidence_view, arg, evidence)?
                        {
                            out.applicable_notices.insert(entry.id);
                            out.check("input correction applicability", Status::Pass,
                                "signed assessment already evaluated this correction under the selected policy",
                                &[entry.id, entry.signature, arg, previous.receipt]);
                            continue;
                        }
                        if entry.blocks_use(
                            impact,
                            arg,
                            None,
                            evidence,
                            out,
                            &mut assessment.withdrawals,
                        ) {
                            if impact == CorrectionImpact::Open {
                                assessment.coverage_reasons.include_premises(&walk);
                            }
                            pending = true;
                        } else {
                            *correction_exclusions.entry(entry.id).or_default() += 1;
                        }
                    }
                    ensure!(!pending, "admitted input correction requires reassessment");
                }
                let docs = &view.evidence.inventory.documents;
                let measurement =
                    MeasurementUse::for_argument(a, |id| docs.get(&id)).unwrap_or_default();
                let reports = std::cell::LazyCell::new(|| {
                    MeasurementUse::reports(a, |id| {
                        docs.get(&id).filter(|_| premises.visited.contains(&id))
                    })
                });
                ensure!(
                    !view.challenged(
                        &c.scope,
                        &premises.visited,
                        |target| measurement
                            .uses(reports.as_ref().and_then(|resolve| resolve(target))),
                        out,
                        &mut assessment.withdrawals
                    )?,
                    "argument under an admitted notice"
                );
                let results = view.warrant(
                    &c,
                    a,
                    &mut proof,
                    &mut assessment,
                    &pending_cases,
                    forwarded.into_inner().flatten(),
                )?;
                proof.require_source()?;
                Ok(results)
            })();
            if result.is_ok() {
                assessment.checked_arguments.insert(arg);
            }
            let out = &mut assessment.receipt;
            match result {
                Ok(results) if !score && proof.result.is_some() => {
                    proof.record_alternatives(&results);
                    if proof.conditional_result.is_some() {
                        out.unknown(
                            "argument alternatives",
                            "the decisive branch requires a choice among admitted alternatives",
                            &[arg],
                        );
                    }
                }
                Ok(_) => {}
                Err(error) => out.warrant_error(arg, &error, &mut assessment.coverage_reasons),
            }
            out.finish_argument_tasks(arg, earlier_tasks);
            proof.finish(out);
        }
        let interpretation = view.check_interpretation(&c, &mut assessment);
        let out = &mut assessment.receipt;
        let withdrawals = &mut assessment.withdrawals;
        correction_exclusions.retain(|id, count| {
            *count == q.arguments.len() && !withdrawals.other_corrections.contains(id)
        });
        for entry in &view.input_corrections {
            if correction_exclusions.contains_key(&entry.id) {
                out.check(
                    "input correction applicability",
                    Status::NotApplicable,
                    "all query arguments exclude the corrected scope",
                    &[entry.id, entry.signature],
                );
            }
        }
        let freshness_complete = match q.current_at {
            Some(now) => {
                view.check_freshness(q, now, out, withdrawals, &mut assessment.fresh_authorities)?
            }
            None => true,
        };
        let mut requirements_met = true;
        for &notice in &q.required_notices {
            let applies = out.applicable_notices.contains(&notice);
            let excluded = out.frontier.is_empty()
                && (withdrawals.excludes_notice(notice)
                    || correction_exclusions.contains_key(&notice));
            if !(applies || excluded) {
                assessment.coverage_reasons.unresolved_notice.insert(notice);
                requirements_met = false;
            }
        }
        ensure!(requirements_met, "required notice applicability unknown");
        if !freshness_complete {
            return Ok(());
        }
        out.horizon_complete = true;
        if !score && primary.is_none() {
            let result = out.claim_standing(None)?;
            out.result = Some(result);
            if result == Standing::Contested {
                out.open_named(
                    "adjudicate-conflict",
                    &[],
                    "adjudicate competing admissible accounts",
                );
            }
            if result == Standing::Unresolved {
                out.open_named("establish-warrant", &[], "no decisive admitted argument");
            }
        }
        // A primary judgment does not inherit the ordinary aggregation rule.
        // A secondary synthesis only describes an already assessed claim.
        if let Some(selected) = interpretation {
            view.interpret_arguments(selected, q.target, &c, &mut assessment);
        }
        Ok(())
    })();
    if let Err(e) = run {
        assessment
            .receipt
            .unknown("query completeness", &e.to_string(), &[q.target, q.policy]);
    }
    assessment
        .coverage_reasons
        .unresolved_notice
        .append(&mut assessment.withdrawals.unresolved_notices);
    Ok(assessment)
}
impl Archive {
    /// Assess the selected head using bounded inventory pages and store its receipt atomically.
    pub fn assess_and_deposit(&self, head: Id, query: &Query) -> Result<(Id, Receipt)> {
        let report = self.assess_and_deposit_report(head, query)?;
        Ok((report.id, report.receipt))
    }

    /// Store the receipt and return the coverage observed in this transaction.
    pub fn assess_and_deposit_report(&self, head: Id, query: &Query) -> Result<AssessmentReport> {
        self.assess_and_deposit_using(head, query, None)
    }

    fn assess_and_deposit_using(
        &self,
        head: Id,
        query: &Query,
        mut cache: Option<&mut coverage_session::CoverageCache>,
    ) -> Result<AssessmentReport> {
        validate_query(query)?;
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.db,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let horizon = self.inventory_reader(head)?;
        if let Some(cache) = cache.as_deref_mut() {
            cache.begin(self)?;
        }
        let mut inventory = ReadInventory::default();
        let mut assessment = assess_in(&horizon, query, &mut inventory, cache.as_deref_mut())?;
        let id = deposit_receipt_in(&horizon, query, &mut assessment, None)?;
        if let Some(cache) = cache.as_deref_mut() {
            cache.after_write(self)?;
        }
        transaction.commit()?;
        Ok(AssessmentReport {
            id,
            receipt: assessment.receipt,
            assessment_scope: AssessmentScope::new(head, query, None),
            coverage_reasons: assessment.coverage_reasons,
            notice_scan_work: cache.map(|cache| cache.finish(&mut inventory)),
        })
    }
}

pub fn deposit_receipt(store: &Archive, s: &Snapshot, q: &Query, r: &Receipt) -> Result<Id> {
    validate_query(q)?;
    store.with_writer(|| {
        let horizon = InventoryReader::materialized(store, s);
        // Only the evaluator can supply both the authoritative transcript and its remaining budget.
        let mut assessment = assess_in(&horizon, q, &mut ReadInventory::default(), None)?;
        ensure!(
            assessment.receipt == *r,
            "supplied receipt differs from the evaluated evidence"
        );
        deposit_receipt_in(&horizon, q, &mut assessment, None)
    })
}

fn deposit_receipt_in(
    horizon: &InventoryReader<'_>,
    q: &Query,
    assessment: &mut Assessment,
    reassessment: Option<(Id, &OpenTasks)>,
) -> Result<Id> {
    let snapshot_id = horizon.deposit_manifest()?;
    let document = receipt_document(horizon, snapshot_id, q, &assessment.receipt, reassessment)?;
    horizon.deposit_derived(&document, &mut assessment.read_budget, None)
}

// Standard native links are derived from the query and its reported outcome.
// Issuance and admission agree on order, cardinality and witness qualifiers.
fn receipt_links(
    head: Id,
    q: &Query,
    r: &Receipt,
    previous: Option<Id>,
) -> impl Iterator<Item = Link> {
    fn links(role: &'static str, ids: impl IntoIterator<Item = Id>) -> impl Iterator<Item = Link> {
        ids.into_iter().map(move |id| link(role, id))
    }
    let mut arguments = q.arguments.to_vec();
    arguments.sort_unstable();
    let witnesses = r.contributing_sources().into_iter().map(|citation| Link {
        qualifier: citation.source.to_string(),
        ..link("source-witness", citation.record)
    });
    [
        link("claim", q.target),
        link("policy", q.policy),
        link("snapshot", head),
    ]
    .into_iter()
    .chain(links("argument", arguments))
    .chain(witnesses)
    .chain(links("dependency", r.dependencies.iter().copied()))
    .chain(links("visible-notice", r.visible_notices.iter().copied()))
    .chain(links(
        "previous-receipt",
        q.previous_receipts.iter().copied(),
    ))
    .chain(links("reassessed-from", previous))
    .chain(links("required-notice", q.required_notices.iter().copied()))
}

pub(crate) fn receipt_document(
    horizon: &InventoryReader<'_>,
    snapshot_id: Id,
    q: &Query,
    r: &Receipt,
    reassessment: Option<(Id, &OpenTasks)>,
) -> Result<Document> {
    let mut edges: Vec<_> =
        receipt_links(snapshot_id, q, r, reassessment.map(|(id, _)| id)).collect();
    let claim = horizon.read(q.target).ok();
    if let Some(c) = claim.as_ref().filter(|c| c.kind == Kind::Claim) {
        edges.extend(c.science_rules().cloned());
    }
    let subject = claim.as_ref().map_or("opaque target", |c| &c.subject);
    let scope = claim
        .as_ref()
        .map_or("unresolved interpretation", |c| &c.scope);
    let mut fields = json!({
        "predicate": claim.as_ref().and_then(|c| c.text_field("predicate")).unwrap_or("uninterpreted"),
        "result": r.result,
        "original_transcript": r,
        "original_query": q,
        "evaluator": EVALUATOR_ID,
    });
    if claim.as_ref().is_some_and(Document::score_only) {
        fields["score_only"] = json!(true);
    }
    if let Some((_, tasks)) = reassessment {
        fields["carried_open_tasks"] = serde_json::to_value(tasks)?;
    }
    Document::new(Kind::Assessment, subject, scope, fields, edges)
}
