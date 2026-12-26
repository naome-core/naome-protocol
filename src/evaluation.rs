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
#[cfg(all(test, feature = "cli"))]
mod manifest_tests;
mod measurement;
pub(crate) mod notice_coverage;
mod open_tasks;
mod query;
pub use query::{
    AssessmentLimitExceeded, DuplicateArgument, DuplicateQueryReference, Query, SelectedArguments,
};
pub(crate) use query::{QueryInput, validate_limits};
mod question;
mod replay;
mod reviewed_warrant;
mod typed_outcome;

mod finite_sets;
mod science;
pub(crate) use argument_evidence::Method;
#[cfg(feature = "cli")]
pub(crate) use argument_evidence::argument_methods;
pub use argument_evidence::{ArgumentEvidence, SourceUse, WarrantBasis};
use calibration_identity::CalibrationIdentities;
use correction::{MeasurementUse, Notice, WithdrawalApplicability, WithdrawalChecks};
use dependency_correction::{
    AdmittedCorrection, CorrectionImpact, DependencyCorrection, admitted_corrections,
    correction_keys,
};
pub use impact::Impact;
pub use inventory::UnscannedRecords;
pub(crate) use inventory::{EvidenceView, ReadInventory};
pub(crate) use measurement::MeasurementCoordinates;
use measurement::Predicate;
pub use open_tasks::{OpenTaskKey, OpenTasks};
pub use question::{
    AssessmentStatus, QuestionCoverageReason, QuestionRecord, QuestionView, ReadStatus,
};
pub use replay::{AssessmentScope, Reassessment, ReassessmentLimits, ReceiptReplay};
pub(crate) use replay::{native_assessment_query, rebuild_receipt};
pub(crate) use reviewed_warrant::ReviewDependencies;
pub use reviewed_warrant::WarrantReview;

pub(crate) const EVALUATOR_ID: &str = "rep-rust-rules";
pub(crate) fn check_only(predicate: &str) -> bool {
    matches!(predicate, "score-above" | "score-within")
}

use crate::{
    profile::{Document, Kind, PublicKey, RESEARCH_POLICY, link},
    store::{Archive, InventoryReadBudget, InventoryReader, Snapshot},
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
    pub result: Option<Standing>,
    pub horizon_complete: bool,
    pub branches: Vec<ReceiptBranch>,
    pub argument_evidence: Vec<ArgumentEvidence>,
    pub open_tasks: OpenTasks,
    pub dependencies: BTreeSet<Id>,
    pub visible_notices: BTreeSet<Id>,
    pub applicable_notices: BTreeSet<Id>,
    pub frontier: BTreeSet<Id>,
    /// First inclusive record in the unexamined suffix at the receipt's pinned horizon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unscanned_records_from: Option<Id>,
    /// Coverage state when the policy delegates classification of absent records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_search: Option<NoticeSearch>,
}
#[derive(PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct NoticeSearch {
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classified_records: Option<BTreeMap<Id, Id>>,
    pub unresolved_records: BTreeSet<Id>,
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

pub struct EvaluationContext<'a, 'db> {
    store: &'a Archive,
    horizon: &'a InventoryReader<'db>,
    inventory: &'a ReadInventory,
    policy: Document,
    policy_id: Id,
    calibration_identities: CalibrationIdentities,
    input_corrections: Vec<AdmittedCorrection>,
    argument_budget: usize,
}
impl<'db> EvaluationContext<'_, 'db> {
    fn doc(&self, id: Id, kind: Kind) -> Result<&Document> {
        let d = self
            .inventory
            .documents
            .get(&id)
            .context("missing, opaque or restricted record")?;
        ensure!(d.kind == kind, "wrong input kind");
        Ok(d)
    }
    fn evidence_view(&self) -> EvidenceView<'_, 'db> {
        EvidenceView {
            store: self.store,
            horizon: self.horizon,
            inventory: self.inventory,
        }
    }
    fn signed(&self, id: Id, scope: &str, role: &str) -> Result<Id> {
        let keys: BTreeMap<String, BTreeSet<PublicKey>> = self.policy.field("keys")?;
        let trusted = keys.get(role).context("no admitted authority for role")?;
        self.evidence_view()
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
        let keys: BTreeMap<String, BTreeSet<PublicKey>> = self.policy.field("keys")?;
        let trusted = keys.get(role).context("no admitted authority for role")?;
        let evidence = self.evidence_view();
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
                        measurement,
                        &mut Receipt::default(),
                        &mut WithdrawalChecks::default()
                    ),
                    Ok(false)
                )
            {
                blocked.insert(signature);
                continue;
            }
            if !self.challenged(scope, &targets, measurement, out, withdrawals)? {
                return Ok(signature);
            }
        }
        if !blocked.is_empty() {
            self.challenged(scope, &blocked, measurement, out, withdrawals)?;
        }
        anyhow::bail!("no admissible {role} signature")
    }

    fn challenged(
        &self,
        scope: &str,
        premises: &BTreeSet<Id>,
        measurement: MeasurementUse<'_>,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
    ) -> Result<bool> {
        let mut open = false;
        for (id, targets) in self.inventory.matching_notices(premises) {
            open |= self.check_notice(id, &targets, scope, measurement, out, withdrawals)?;
        }
        Ok(open)
    }

    fn check_notice(
        &self,
        id: Id,
        targets: &[Id],
        scope: &str,
        measurement: MeasurementUse<'_>,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
    ) -> Result<bool> {
        let n = &self.inventory.documents[&id];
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
            let applicability = notice.withdrawal(scope, measurement);
            withdrawals.record(id, targets, &applicability);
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
                self.inventory.notices.contains(id) && !out.applicable_notices.contains(id) && {
                    let notice = Notice(&self.inventory.documents[id]);
                    notice.in_scope(scope)
                        && matches!(notice.action(), Some("withdraw" | "replace" | "challenge"))
                }
            })
            .collect();
        let targets: BTreeSet<_> = required
            .iter()
            .flat_map(|id| self.inventory.documents[id].roles("target"))
            .collect();
        let trusted = if targets.is_empty() {
            BTreeSet::new()
        } else {
            self.policy
                .field::<BTreeMap<String, BTreeSet<PublicKey>>>("keys")
                .ok()
                .and_then(|mut keys| keys.remove("horizon"))
                .unwrap_or_default()
        };
        let evidence = self.evidence_view();
        let mut eligible = BTreeMap::<Id, BTreeSet<Id>>::new();
        let mut all_fresh = true;
        for source in sources {
            let mut fresh = false;
            let mut rejected = Receipt::default();
            let mut freshness_withdrawals = WithdrawalChecks::default();
            for (&id, d) in &self.inventory.documents {
                if d.subject == source
                    && matches!(
                        notice_coverage::search_role(d),
                        notice_coverage::SearchRole::Freshness
                    )
                    && let Ok(time) = d.field::<u64>("time")
                    && time <= now
                    && now - time <= max_age
                    && let Ok(h) = d.one("inventory")
                    && (!fresh
                        || targets.contains(&id)
                        || targets.contains(&h)
                        || self
                            .inventory
                            .attestations(id)
                            .any(|(sig, _)| targets.contains(&sig)))
                    && let Ok(inventory) = self.store.linked_snapshot_in(self.horizon, h)
                    && inventory.source == source
                    && self.horizon.covers(&inventory)?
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
                            .inventory
                            .attestations(id)
                            .any(|(sig, _)| targets.contains(&sig))
                        {
                            for sig in evidence.signatures(id, scope, "horizon", &trusted) {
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
                            measurement,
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
            let targets: Vec<_> = Notice(&self.inventory.documents[&id])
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
                MeasurementUse::default(),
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
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Rule {
            predicate: String,
            polarity: String,
            required: BTreeSet<String>,
            scientific: BTreeSet<String>,
            exemptions: BTreeMap<String, String>,
            role: String,
        }
        let rules: BTreeMap<String, Rule> = self.policy.field("rules")?;
        let name = a.field::<String>("rule")?;
        let rule = rules.get(&name).context("unrecognised warrant")?;
        ensure!(
            rule.predicate == c.field::<String>("predicate")?
                && !rule.scientific.is_empty()
                && ["pro", "con"].contains(&rule.polarity.as_str()),
            "inapplicable warrant policy"
        );
        let mut outcomes = BTreeMap::new();
        for id in a.roles("test") {
            let d = self.doc(id, Kind::Assessment)?;
            ensure!(
                d.scope == c.scope
                    && d.subject == c.subject
                    && d.one("claim")? == a.one("claim")?
                    && d.field::<String>("rule")? == name,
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
            let test: String = d.field("test")?;
            let status: Status = d.field("status")?;
            ensure!(
                outcomes.insert(test.clone(), status).is_none(),
                "ambiguous test inputs"
            );
            if status == Status::Pass && rule.scientific.contains(&test) {
                let cited = proof.signed_sources(id, d, self);
                if rule.required.contains(&test) && cited.is_empty() {
                    proof.uncited_required_tests.insert(test.clone());
                }
            }
            out.check(
                &test,
                status,
                "accepted signed check under pinned warrant policy",
                &[id, sig],
            );
        }
        let mut complete = true;
        for test in &rule.required {
            match outcomes.get(test) {
                Some(Status::Pass) => (),
                Some(Status::NotApplicable)
                    if rule
                        .exemptions
                        .get(test)
                        .is_some_and(|e| outcomes.get(e) == Some(&Status::Pass)) => {}
                Some(Status::Fail) => return Ok(vec![]),
                _ => {
                    out.unknown(
                        test,
                        "required check or exemption outstanding",
                        &[a.one("claim")?],
                    );
                    complete = false;
                }
            }
        }
        let applicable = rule
            .scientific
            .iter()
            .any(|test| outcomes.get(test) == Some(&Status::Pass));
        if !applicable {
            out.unknown(
                "scientific warrant",
                "no applicable scientific test passed",
                &[a.one("claim")?],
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
    ) -> Result<Vec<Standing>> {
        let out = &mut assessment.receipt;
        let withdrawals = &mut assessment.withdrawals;
        let id = proof.argument;
        let method = a.require_argument_method()?;
        let finite_set = self.check_claim_bindings(method, c, a)?;
        match method {
            Method::DefinedRule => Ok(vec![self.defined_rule(c, a, proof, out)?]),
            Method::SimultaneousBounds => {
                let result =
                    self.measurement(c, a, out, withdrawals, &mut assessment.coverage_reasons)?;
                for edge in &a.inputs {
                    if edge.role != "claim" {
                        proof.cite(id, edge.target);
                    }
                }
                Ok(result)
            }
            Method::SignedTests => self.signed_tests(c, a, out, proof, withdrawals),
            Method::ReviewedWarrant => {
                self.reviewed_warrant(c, a, proof, assessment, pending_cases)
            }
            Method::TypedOutcome => {
                ensure!(
                    c.field::<String>("predicate")? == "training-target",
                    "wrong predicate for a typed outcome"
                );
                let profile_id = c.one("target-profile")?;
                let profile = self.doc(profile_id, Kind::Profile)?;
                let outcome_id = a.one("outcome")?;
                let outcome = self.doc(outcome_id, Kind::Occurrence)?;
                ensure!(
                    outcome.subject == c.subject
                        && outcome.scope == c.scope
                        && outcome.one("target-profile")? == profile_id,
                    "typed outcome differs in subject, scope or profile"
                );
                let target =
                    crate::training_target::AttestedTarget::from_occurrence(profile, outcome)?;
                let signature = self.warrant_signature(
                    outcome_id,
                    &c.scope,
                    "outcome",
                    MeasurementUse::from_reading(outcome),
                    out,
                    withdrawals,
                )?;
                out.check(
                    "typed outcome",
                    Status::Pass,
                    "profile-checked target attested by an admitted issuer",
                    &[id, profile_id, outcome_id, signature],
                );
                proof.cite(id, outcome_id);
                for source in outcome.roles("variant-source") {
                    proof.cite(outcome_id, source);
                }
                out.branches.push(ReceiptBranch::Target {
                    training_target: target,
                });
                Ok(vec![Standing::Supported])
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
                    p.scope == c.scope
                        && p.subject == c.subject
                        && p.field::<String>("unit")? == "um"
                        && measurement::matches_registered_rules(c, p),
                    "projection scope or scoring rule mismatch"
                );
                let hull: MeasurementInterval = p.field("hull")?;
                ensure!(hull.0[0] <= hull.0[1], "empty certified hull");
                let score = Predicate::from_claim(c)?.score(hull.0);
                proof.cite(id, p_id);
                out.branches.push(ReceiptBranch::CertifiedHull {
                    hull,
                    score,
                    mode: p.field("mode")?,
                    event: p.field("event")?,
                });
                if check_only(&c.field::<String>("predicate")?) {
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
                let transcript = replay::delegated_transcript(r)?;
                out.check(
                    "delegated result",
                    Status::Pass,
                    "accepted signed assessment under local role policy",
                    &[id, original, sig],
                );
                let horizon = r.one("snapshot")?;
                let original_view = self.store.linked_snapshot_in(self.horizon, horizon)?;
                ensure!(
                    self.horizon.covers(&original_view)?,
                    "delegated inventory is unavailable"
                );
                let lineage =
                    self.horizon
                        .explain(&[original], "read", self.horizon.member_count(), 48);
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
                self.delegated_sources(original, r, &original_view, proof)?;
                let result = r.field("result")?;
                let outcomes = Receipt::delegated_standings(result, transcript.as_ref());
                let typed = c.field::<String>("predicate")? == "training-target";
                if let Some(transcript) = transcript {
                    if !transcript.horizon_complete {
                        transcript.check_branch_warrants()?;
                    }
                    self.check_forwarded_bindings(r.one("claim")?, c, &transcript)?;
                    ensure!(
                        !typed
                            || transcript.horizon_complete
                            || !matches!(result, Standing::Supported | Standing::Contested),
                        "incomplete typed outcome receipt"
                    );
                    if transcript.horizon_complete {
                        self.forward_scoped_evidence(c, typed, &transcript, original, proof, out)?;
                    }
                } else {
                    proof.case_attribution_missing = result == Standing::Contested;
                    ensure!(
                        !typed || result != Standing::Supported,
                        "delegated training target needs a typed outcome receipt"
                    );
                }
                Ok(outcomes)
            }
            method => science::evaluate(
                method,
                c,
                a,
                finite_set,
                |id| {
                    self.inventory
                        .documents
                        .get(&id)
                        .context("missing scientific input")
                },
                out,
                proof,
            )
            .map(|standing| vec![standing]),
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
        let evidence = self.evidence_view();
        // Only measurement arguments in the delegated lineage establish actual use.
        let arguments: Vec<_> = lineage
            .iter()
            .copied()
            .filter(|id| {
                self.inventory
                    .documents
                    .get(id)
                    .is_some_and(|document| document.kind == Kind::Argument)
            })
            .collect();
        let mut pending = false;
        for &id in &self.inventory.notices {
            let notice = &self.inventory.documents[&id];
            if DependencyCorrection::is_correction(notice) {
                continue;
            }
            let uses = self.calibration_identities.affected_uses(
                &evidence,
                id,
                notice,
                arguments.iter().copied(),
                self.horizon.member_count(),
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
        s.ensure_hydrated()?;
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
    read_budget: InventoryReadBudget,
    checked_arguments: BTreeSet<Id>,
    fresh_authorities: BTreeSet<String>,
}

pub(crate) fn assess_with_inventory(
    store: &Archive,
    s: &Snapshot,
    q: &Query,
    inventory: &mut ReadInventory,
) -> Result<Assessment> {
    assess_in(
        store,
        &InventoryReader::materialized(store, s),
        q,
        inventory,
        None,
    )
}

fn assess_in(
    store: &Archive,
    horizon: &InventoryReader<'_>,
    q: &Query,
    inventory: &mut ReadInventory,
    cache: Option<&mut coverage_session::CoverageCache>,
) -> Result<Assessment> {
    let mut assessment = Assessment {
        receipt: Receipt::default(),
        coverage_reasons: AssessmentCoverage::default(),
        withdrawals: WithdrawalChecks::default(),
        read_budget: InventoryReadBudget::new(q.byte_limit),
        checked_arguments: BTreeSet::new(),
        fresh_authorities: BTreeSet::new(),
    };
    let target = horizon.read(q.target);
    let score = target
        .as_ref()
        .ok()
        .and_then(Document::builtin_predicate)
        .is_some_and(check_only);
    assessment.receipt.result = if score {
        None
    } else {
        Some(Standing::Unresolved)
    };
    let run = (|| -> Result<()> {
        let c = assessment.coverage_reasons.query_input(q.target, target)?;
        ensure!(c.kind == Kind::Claim, "query target is not a claim");
        let policy = assessment
            .coverage_reasons
            .query_input(q.policy, horizon.read(q.policy))?;
        ensure!(
            policy.kind == Kind::Policy && policy.scope == RESEARCH_POLICY,
            "unsupported query policy"
        );
        let source_required = if policy.fields.contains_key("source_required_for") {
            let predicates: BTreeSet<String> = policy.field("source_required_for")?;
            ensure!(
                predicates.iter().all(|p| !p.trim().is_empty()),
                "empty source policy predicate"
            );
            predicates.contains(&c.field::<String>("predicate")?)
        } else {
            false
        };
        assessment.receipt.dependencies.extend([q.target, q.policy]);
        let coverage = notice_coverage::CoverageAuthority::from_policy(&policy)?;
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
        let evidence_view = EvidenceView {
            store,
            horizon,
            inventory,
        };
        let calibration_identities =
            CalibrationIdentities::admit(&evidence_view, &policy, q.budget)?;
        let input_corrections = admitted_corrections(&evidence_view, &correction_keys(&policy)?)?;
        let view = EvaluationContext {
            store,
            horizon,
            inventory,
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
        }
        let mut correction_exclusions: BTreeMap<Id, usize> = BTreeMap::new();
        for &arg in q.arguments.iter() {
            let out = &mut assessment.receipt;
            let earlier_tasks = std::mem::take(&mut out.open_tasks);
            let mut walk = horizon.evidence_walk(&[arg], None, q.budget);
            let argument = view.doc(arg, Kind::Argument);
            if argument
                .as_ref()
                .is_ok_and(|a| a.argument_method() == Some(Method::DefinedRule))
            {
                view.retain_rule_premises(arg, &mut walk.closure)?;
            }
            let evidence = &walk.closure;
            out.dependencies.extend(&evidence.visited);
            let mut proof =
                ArgumentEvidence::new(arg, argument.as_ref().ok().copied(), source_required, out);
            if !score {
                proof.result = Some(Standing::Unresolved);
            }
            let recorded_reading = argument
                .as_ref()
                .ok()
                .filter(|a| a.argument_method() == Some(Method::RecordedDifference))
                .and_then(|a| a.one("reading").ok());
            let recorded_premises = recorded_reading
                .map(|reading| horizon.evidence_walk(&[arg], Some(reading), q.budget));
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
                    a.subject == c.subject && a.scope == c.scope && a.one("claim")? == q.target,
                    "argument targets a different claim"
                );
                let mut pending_cases = BTreeSet::new();
                if !view.input_corrections.is_empty() {
                    let alternatives =
                        ReviewDependencies::from_argument(arg, a, &view.inventory.documents);
                    let forwarded =
                        dependency_correction::ForwardedCorrections::from_argument(&view, a);
                    let evidence_view = view.evidence_view();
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
                                &mut pending_cases,
                            )?
                        {
                            continue;
                        }
                        if impact != CorrectionImpact::Outside
                            && let Some(previous) = &forwarded
                            && previous.covers(entry, &evidence_view, arg, evidence)?
                        {
                            out.applicable_notices.insert(entry.id);
                            out.check("input correction applicability", Status::Pass,
                                "signed assessment already evaluated this correction under the selected policy",
                                &[entry.id, entry.signature, arg, previous.receipt]);
                            continue;
                        }
                        if entry.blocks_use(impact, arg, evidence, out) {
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
                let measurement =
                    MeasurementUse::for_argument(a, |id| view.inventory.documents.get(&id))
                        .unwrap_or_default();
                ensure!(
                    !view.challenged(
                        &c.scope,
                        &premises.visited,
                        measurement,
                        out,
                        &mut assessment.withdrawals
                    )?,
                    "argument under an admitted notice"
                );
                let results = view.warrant(&c, a, &mut proof, &mut assessment, &pending_cases)?;
                proof.require_source()?;
                Ok(results)
            })();
            if result.is_ok() {
                assessment.checked_arguments.insert(arg);
            }
            let out = &mut assessment.receipt;
            match result {
                Ok(results) if !score => {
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
        let out = &mut assessment.receipt;
        let withdrawals = &mut assessment.withdrawals;
        if !q.arguments.is_empty() {
            for entry in &view.input_corrections {
                if correction_exclusions.get(&entry.id) == Some(&q.arguments.len())
                    && !withdrawals.reaches_calibration_report(entry.id)
                {
                    out.check(
                        "input correction applicability",
                        Status::NotApplicable,
                        "all query arguments exclude the corrected scope",
                        &[entry.id, entry.signature],
                    );
                }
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
            let endpoints = BTreeSet::from([notice]);
            let applies = out.applicable_notices.contains(&notice);
            let excluded = out.frontier.is_empty() && withdrawals.excludes_notice(&endpoints);
            let input_excluded = out.frontier.is_empty()
                && !q.arguments.is_empty()
                && correction_exclusions.get(&notice) == Some(&q.arguments.len())
                && !withdrawals.reaches_calibration_report(notice);
            if !(applies || excluded || input_excluded) {
                assessment.coverage_reasons.unresolved_notice.insert(notice);
                requirements_met = false;
            }
        }
        ensure!(requirements_met, "required notice applicability unknown");
        if !freshness_complete {
            return Ok(());
        }
        out.horizon_complete = true;
        if !score {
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
        let mut assessment =
            assess_in(self, &horizon, query, &mut inventory, cache.as_deref_mut())?;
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
    let transaction = store.write_transaction()?;
    let horizon = InventoryReader::materialized(store, s);
    // Only the evaluator can supply both the authoritative transcript and its remaining budget.
    let mut assessment = assess_in(store, &horizon, q, &mut ReadInventory::default(), None)?;
    ensure!(
        assessment.receipt == *r,
        "supplied receipt differs from the evaluated evidence"
    );
    let id = deposit_receipt_in(&horizon, q, &mut assessment, None)?;
    transaction.commit()?;
    Ok(id)
}

fn deposit_receipt_in(
    horizon: &InventoryReader<'_>,
    q: &Query,
    assessment: &mut Assessment,
    reassessment: Option<(Id, &OpenTasks)>,
) -> Result<Id> {
    let snapshot_id = horizon.deposit_manifest()?;
    let document = receipt_document(horizon, snapshot_id, q, &assessment.receipt, reassessment)?;
    horizon.deposit_derived(&document, assessment.read_budget.bytes_mut(), None)
}

pub(crate) fn receipt_document(
    horizon: &InventoryReader<'_>,
    snapshot_id: Id,
    q: &Query,
    r: &Receipt,
    reassessment: Option<(Id, &OpenTasks)>,
) -> Result<Document> {
    let mut edges = vec![
        link("claim", q.target),
        link("policy", q.policy),
        link("snapshot", snapshot_id),
    ];
    edges.extend(
        q.arguments
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|x| link("argument", x)),
    );
    for citation in r.contributing_sources() {
        let mut witness = link("source-witness", citation.record);
        witness.qualifier = citation.source.to_string();
        edges.push(witness);
    }
    edges.extend(r.dependencies.iter().map(|x| link("dependency", *x)));
    edges.extend(r.visible_notices.iter().map(|x| link("visible-notice", *x)));
    edges.extend(
        q.previous_receipts
            .iter()
            .map(|id| link("previous-receipt", *id)),
    );
    edges.extend(reassessment.map(|(id, _)| link("reassessed-from", id)));
    edges.extend(
        q.required_notices
            .iter()
            .map(|x| link("required-notice", *x)),
    );
    let claim = horizon.read(q.target).ok();
    if let Some(c) = claim.as_ref().filter(|c| c.kind == Kind::Claim) {
        edges.extend(c.science_rules().cloned());
    }
    let subject = claim.as_ref().map_or("opaque target", |c| &c.subject);
    let scope = claim
        .as_ref()
        .map_or("unresolved interpretation", |c| &c.scope);
    let mut fields = json!({
        "predicate": claim.as_ref().and_then(|c|c.field::<String>("predicate").ok()).unwrap_or_else(||"uninterpreted".into()),
        "result": r.result,
        "original_transcript": r,
        "original_query": q,
        "evaluator": EVALUATOR_ID,
    });
    if let Some((_, tasks)) = reassessment {
        fields["carried_open_tasks"] = serde_json::to_value(tasks)?;
    }
    Document::new(Kind::Assessment, subject, scope, fields, edges)
}
