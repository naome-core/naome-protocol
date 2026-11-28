mod argument_evidence;
pub(crate) mod calibration_identity;
pub(crate) mod correction;
pub(crate) mod dependency_correction;
mod impact;
mod inventory;
#[cfg(all(test, feature = "cli"))]
mod manifest_tests;
mod measurement;
pub(crate) mod notice_coverage;
mod question;
mod replay;
mod reviewed_warrant;
mod rules;
mod science;
#[cfg(feature = "cli")]
pub(crate) use argument_evidence::argument_methods;
pub use argument_evidence::{ArgumentEvidence, SourceUse, WarrantBasis};
use calibration_identity::CalibrationIdentities;
use correction::{
    MeasurementUse, Notice, WithdrawalApplicability, WithdrawalChecks, WithdrawalRules,
};
use dependency_correction::{
    CorrectionImpact, DependencyCorrection, admitted_corrections, correction_keys,
};
pub use impact::Impact;
pub(crate) use inventory::{EvidenceView, ReadInventory};
use measurement::Predicate;
pub use question::{QuestionRecord, QuestionView};
pub(crate) use replay::rebuild_receipt;
pub use replay::{Reassessment, ReceiptReplay};
pub use reviewed_warrant::WarrantReview;
#[cfg(feature = "cli")]
pub(crate) use rules::replay_evaluator_ids;
use rules::{ArgumentRules, EvaluatorRules};
pub(crate) use rules::{EVALUATOR_ID, manifest_encoding};
#[cfg(feature = "cli")]
pub(crate) use rules::{FIXTURE_EVALUATOR_ID, V0_1_0_EVALUATOR_ID};

use crate::{
    migration::Equivalence,
    profile::{Document, Kind, PUBLIC, link},
    store::{Archive, InventoryReader, Snapshot},
    wire::{Format, Id},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    Supported,
    Refuted,
    Unresolved,
    Contested,
}
impl Standing {
    fn both(pro: bool, con: bool) -> Self {
        match (pro, con) {
            (true, true) => Self::Contested,
            (true, false) => Self::Supported,
            (false, true) => Self::Refuted,
            _ => Self::Unresolved,
        }
    }
}
pub fn default_byte_limit() -> usize {
    64 * 1024 * 1024
}
pub(crate) fn check_receipt_budget(query: &Query) -> Result<()> {
    ensure!(
        query.budget <= 100_000 && query.byte_limit <= default_byte_limit(),
        "receipt evaluation budget exceeds 100000 steps or 64 MiB"
    );
    Ok(())
}
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub target: Id,
    pub arguments: Vec<Id>,
    pub policy: Id,
    pub budget: usize,
    #[serde(default = "default_byte_limit")]
    pub byte_limit: usize,
    #[serde(default)]
    pub mappings: Vec<Id>,
    #[serde(default)]
    pub previous_receipts: Vec<Id>,
    /// Require a notice to apply or establish a signed withdrawal’s inapplicability.
    #[serde(default)]
    pub required_notices: Vec<Id>,
    #[serde(default)]
    pub current_at: Option<u64>,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Check {
    pub test: String,
    pub status: Status,
    pub basis: String,
    pub inputs: Vec<Id>,
}
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Receipt {
    pub checks: Vec<Check>,
    pub result: Option<Standing>,
    pub horizon_complete: bool,
    pub branches: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    // Kept only for serializing the pinned transcript of the earlier writer.
    #[doc(hidden)]
    pub warrant_reviews: Vec<WarrantReview>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argument_evidence: Vec<ArgumentEvidence>,
    pub obligations: BTreeSet<String>,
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
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct NoticeSearch {
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classified_occurrences: Option<BTreeMap<Id, Id>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classified_records: Option<BTreeMap<Id, Id>>,
    pub unresolved_records: BTreeSet<Id>,
}
impl Receipt {
    // The existing evaluator could also match a named signed test when a
    // historical query listed a non-notice ID in required_notices.
    fn legacy_excludes_non_notice(&self, endpoints: &BTreeSet<Id>) -> bool {
        let mut checks = self
            .checks
            .iter()
            .filter(|check| {
                check.test == WITHDRAWAL_APPLICABILITY
                    && check
                        .inputs
                        .first()
                        .is_some_and(|id| endpoints.contains(id))
            })
            .peekable();
        checks.peek().is_some() && checks.all(|check| check.status == Status::NotApplicable)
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
        self.obligations.insert(reason.into());
    }
}
pub type Evaluation<'a> = EvaluationContext<'a, 'a>;

pub struct EvaluationContext<'a, 'db> {
    store: &'a Archive,
    horizon: &'a InventoryReader<'db>,
    inventory: &'a ReadInventory,
    aliases: Equivalence,
    policy: Document,
    policy_id: Id,
    rules: &'static EvaluatorRules,
    calibration_identities: CalibrationIdentities,
    input_corrections: bool,
    scoped_corrections: bool,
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
            aliases: &self.aliases,
        }
    }
    fn signed(&self, id: Id, scope: &str, role: &str) -> Result<Id> {
        let keys: BTreeMap<String, BTreeSet<String>> = self.policy.field("keys")?;
        let trusted = keys.get(role).context("no admitted authority for role")?;
        self.evidence_view()
            .signature(id, scope, role, trusted)
            .with_context(|| format!("no admissible {role} signature"))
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
        for &id in &self.inventory.notices {
            let n = &self.inventory.documents[&id];
            if (self.input_corrections || self.scoped_corrections)
                && DependencyCorrection::is_correction(n)
            {
                continue;
            }
            let notice = Notice(n);
            if !notice.in_scope(scope) {
                continue;
            }
            let targets: Vec<_> = notice.matching_targets(&self.aliases, premises).collect();
            if targets.is_empty() {
                continue;
            }
            let Ok(signature) = self.signed(id, &n.scope, "notice") else {
                out.check(
                    "notice authority",
                    Status::Fail,
                    "no admitted challenge issuer",
                    &[id],
                );
                continue;
            };
            let reason: String = n.field("reason")?;
            ensure!(!reason.is_empty(), "missing notice reason");
            let action: String = n.field("action")?;
            if self.rules.withdrawal != WithdrawalRules::ScopeOnly && action == "withdraw" {
                let mut inputs = vec![id, signature];
                if self.rules.withdrawal != WithdrawalRules::FirstScoped {
                    // Identify the targets checked for this use, including when only some
                    // targets of a notice occur in the warrant.
                    inputs.extend(targets.iter().copied());
                }
                let applicability = notice.withdrawal(scope, measurement, self.rules.withdrawal);
                withdrawals.record(id, &targets, &applicability);
                match applicability {
                    WithdrawalApplicability::Applies => {}
                    WithdrawalApplicability::Excluded => {
                        out.check(
                            WITHDRAWAL_APPLICABILITY,
                            Status::NotApplicable,
                            "measurement outside the withdrawn mode or event interval",
                            &inputs,
                        );
                        continue;
                    }
                    WithdrawalApplicability::Unknown(error) => {
                        out.unknown(WITHDRAWAL_APPLICABILITY, &error.to_string(), &inputs);
                        open = true;
                        continue;
                    }
                }
            }
            out.applicable_notices.insert(id);
            out.check("scoped notice", Status::Pass, &reason, &[id, signature]);
            ensure!(
                matches!(action.as_str(), "withdraw" | "challenge" | "replace"),
                "unrecognised notice action"
            );
            out.obligations.insert(format!(
                "{action} requires a fresh warrant for the affected argument"
            ));
            open = true;
        }
        Ok(open)
    }
    fn signed_tests(
        &self,
        c: &Document,
        a: &Document,
        out: &mut Receipt,
        proof: &mut ArgumentEvidence,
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
            let sig = self.signed(id, &d.scope, &rule.role)?;
            let test: String = d.field("test")?;
            let status: Status = d.field("status")?;
            ensure!(
                outcomes.insert(test.clone(), status).is_none(),
                "ambiguous test inputs"
            );
            if status == Status::Pass && rule.scientific.contains(&test) {
                let cited = proof.signed_sources(id, d, self);
                if rule.required.contains(&test) && !cited {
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
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
    ) -> Result<Vec<Standing>> {
        let id = proof.argument;
        match a.field::<String>("method")?.as_str() {
            "simultaneous-bounds" => {
                let result = self.measurement(c, a, out, withdrawals)?;
                for edge in &a.inputs {
                    if edge.role != "claim" {
                        proof.cite(id, edge.target);
                    }
                }
                Ok(result)
            }
            "signed-tests" => self.signed_tests(c, a, out, proof),
            method if Some(method) == self.rules.arguments.review_method() => {
                self.reviewed_warrant(c, a, proof, out)
            }
            "typed-outcome" => {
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
                let target: crate::training_target::TrainingTarget = outcome.field("target")?;
                target.check(profile, outcome)?;
                let signature = self.signed(outcome_id, &c.scope, "outcome")?;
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
                out.branches.push(json!({"training_target":target}));
                Ok(vec![Standing::Supported])
            }
            "certified-hull" => {
                let p_id = a.one("projection")?;
                let p = self.doc(p_id, Kind::Projection)?;
                let sig = self.signed(p_id, &p.scope, "projection")?;
                ensure!(
                    p.scope == c.scope
                        && p.subject == c.subject
                        && p.field::<String>("unit")? == "um"
                        && p.fields.get("threshold") == c.fields.get("threshold")
                        && p.fields.get("band") == c.fields.get("band"),
                    "projection scope or scoring rule mismatch"
                );
                let hull = p.field::<[i64; 2]>("hull")?;
                ensure!(hull[0] <= hull[1], "empty certified hull");
                let score = Predicate::from_claim(c)?.score(hull);
                proof.cite(id, p_id);
                out.branches.push(json!({"hull":hull,"score":score}));
                if self
                    .rules
                    .arguments
                    .check_only(&c.field::<String>("predicate")?)
                {
                    out.check(
                        "certified hull score",
                        score,
                        "verified scoped projection",
                        &[p_id, sig],
                    );
                } else {
                    out.unknown(
                        "physical warrant",
                        "missing joint-bound warrant",
                        &[p_id, sig],
                    );
                }
                Ok(vec![])
            }
            "delegated" => {
                let original = a.one("receipt")?;
                let r = self.doc(original, Kind::Assessment)?;
                ensure!(
                    r.subject == c.subject
                        && r.scope == c.scope
                        && r.one("claim")? == a.one("claim")?
                        && r.field::<String>("predicate")? == c.field::<String>("predicate")?,
                    "delegated receipt target mismatch"
                );
                let sig = self.signed(original, &c.scope, "assessor")?;
                out.check(
                    "delegated result",
                    Status::Pass,
                    "accepted signed assessment under local role policy",
                    &[id, original, sig],
                );
                let horizon = r.one("snapshot")?;
                let original_view =
                    self.store
                        .linked_snapshot_in(self.horizon, horizon, self.rules.manifests)?;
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
                for (notice_id, n) in &self.inventory.documents {
                    if n.kind == Kind::Notice
                        && !((self.input_corrections || self.scoped_corrections)
                            && DependencyCorrection::is_correction(n))
                        && !original_view.objects.contains(notice_id)
                        && Notice(n).refers_to(&self.aliases, &lineage.visited)
                    {
                        bail!("delegated receipt requires reassessment after a later notice");
                    }
                }
                if self.scoped_corrections
                    && self.linked_calibration_requires_reassessment(
                        r,
                        original,
                        &lineage.visited,
                        out,
                    )?
                {
                    return Ok(vec![]);
                }
                if self.rules.arguments == ArgumentRules::Unified {
                    self.delegated_sources(original, r, &original_view, proof)?;
                }
                Ok(vec![r.field("result")?])
            }
            method => science::evaluate(
                method,
                c,
                a,
                self.rules.millimetres,
                |id| {
                    self.inventory
                        .documents
                        .get(&id)
                        .cloned()
                        .context("missing scientific input")
                },
                out,
                proof,
            ),
        }
    }

    fn linked_calibration_requires_reassessment(
        &self,
        previous: &Document,
        receipt: Id,
        lineage: &BTreeSet<Id>,
        out: &mut Receipt,
    ) -> Result<bool> {
        let mut applied = BTreeSet::new();
        if let Ok(transcript) = previous.field::<Receipt>("original_transcript") {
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
            let mut frontier = BTreeSet::new();
            let uses = self.calibration_identities.affected_uses(
                &evidence,
                id,
                notice,
                arguments.iter().copied(),
                self.horizon.member_count(),
                &mut frontier,
            )?;
            let previously_applied = self.aliases.intersects(id, &applied);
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
    assess_for_evaluator(store, s, q, EVALUATOR_ID)
}

pub(crate) fn assess_for_evaluator(
    store: &Archive,
    s: &Snapshot,
    q: &Query,
    evaluator: &str,
) -> Result<Receipt> {
    store.with_read_view(|| {
        s.ensure_hydrated()?;
        Ok(assess_with_inventory(store, s, q, evaluator, &mut ReadInventory::default())?.receipt)
    })
}

#[derive(Default)]
pub(crate) struct Assessment {
    pub(crate) receipt: Receipt,
    pub(crate) withdrawals: WithdrawalChecks,
}

pub(crate) fn assess_with_inventory(
    store: &Archive,
    s: &Snapshot,
    q: &Query,
    evaluator: &str,
    inventory: &mut ReadInventory,
) -> Result<Assessment> {
    assess_in(
        store,
        &InventoryReader::materialized(store, s),
        q,
        evaluator,
        inventory,
    )
}

fn assess_in(
    store: &Archive,
    horizon: &InventoryReader<'_>,
    q: &Query,
    evaluator: &str,
    inventory: &mut ReadInventory,
) -> Result<Assessment> {
    let rules = EvaluatorRules::for_id(evaluator)?;
    let withdrawal_rules = rules.withdrawal;
    let mut assessment = Assessment::default();
    let out = &mut assessment.receipt;
    let withdrawals = &mut assessment.withdrawals;
    let target = horizon.read(q.target);
    let score = target
        .as_ref()
        .ok()
        .and_then(|c| c.field::<String>("predicate").ok())
        .is_some_and(|x| rules.arguments.check_only(&x));
    out.result = if score {
        None
    } else {
        Some(Standing::Unresolved)
    };
    let run = (|| -> Result<()> {
        let c = target?;
        ensure!(c.kind == Kind::Claim, "query target is not a claim");
        let policy = horizon.read(q.policy)?;
        ensure!(
            policy.kind == Kind::Policy && policy.scope == "research-policy-1",
            "unsupported query policy"
        );
        let unified = rules.arguments == ArgumentRules::Unified;
        let source_required = if unified && policy.fields.contains_key("source_required_for") {
            let predicates: BTreeSet<String> = policy.field("source_required_for")?;
            ensure!(
                predicates.iter().all(|p| !p.trim().is_empty()),
                "empty source policy predicate"
            );
            predicates.contains(&c.field::<String>("predicate")?)
        } else {
            false
        };
        out.dependencies.extend([q.target, q.policy]);
        let coverage = rules
            .notice_coverage
            .map(|version| notice_coverage::CoverageAuthority::from_policy(version, &policy))
            .transpose()?
            .flatten();
        inventory.search(
            store,
            horizon,
            q,
            out,
            &rules.notice_budget,
            coverage.as_ref(),
        )?;
        let mut aliases = Equivalence::default();
        for &mapping in &q.mappings {
            aliases.add(store.verify_mapping_in(horizon, mapping, rules.manifests)?);
            out.dependencies.insert(mapping);
        }
        for &id in &q.previous_receipts {
            let prior = horizon.read(id)?;
            ensure!(
                prior.kind == Kind::Assessment && aliases.equivalent(prior.one("claim")?, q.target),
                "previous receipt covers another target"
            );
        }
        let calibration_identities = if rules.physical_identity {
            CalibrationIdentities::admit(
                &EvidenceView {
                    store,
                    horizon,
                    inventory,
                    aliases: &aliases,
                },
                &policy,
                q.budget,
            )?
        } else {
            CalibrationIdentities::default()
        };
        let corrections = rules.corrections.for_policy(&policy);
        let view = EvaluationContext {
            store,
            horizon,
            inventory,
            aliases,
            policy,
            policy_id: q.policy,
            rules,
            calibration_identities,
            input_corrections: corrections.input_versions,
            scoped_corrections: corrections.scoped,
        };
        let input_corrections = if corrections.input_versions {
            admitted_corrections(
                &view.evidence_view(),
                &correction_keys(&view.policy)?,
                corrections.scoped,
            )?
        } else {
            Vec::new()
        };
        if rules.notice_coverage.is_some() {
            for entry in &input_corrections {
                out.check(
                    "input correction authority",
                    Status::Pass,
                    "verified signature for the exact source version and correction scope",
                    &[entry.id, entry.signature],
                );
            }
        }
        let mut correction_exclusions: BTreeMap<Id, usize> = BTreeMap::new();
        let mut pro = false;
        let mut con = false;
        for &arg in &q.arguments {
            let evidence = horizon.explain(&[arg], "read", q.budget, 48);
            // Preserve the archival provenance used to replay historical receipts.
            out.dependencies.extend(&evidence.visited);
            let argument = view.doc(arg, Kind::Argument);
            let mut proof =
                ArgumentEvidence::new(arg, argument.as_ref().ok().copied(), source_required, out);
            if !score {
                proof.result = Some(Standing::Unresolved);
            }
            let recorded_reading = argument
                .as_ref()
                .ok()
                .filter(|a| {
                    a.fields.get("method").and_then(Value::as_str) == Some("recorded-difference")
                })
                .and_then(|a| a.one("reading").ok());
            let recorded_premises = recorded_reading
                .map(|reading| horizon.explain_recorded_reading(arg, reading, q.budget));
            let premises = recorded_premises.as_ref().unwrap_or(&evidence);
            out.frontier.extend(premises.frontier.keys());
            if rules.notice_coverage.is_some() && !premises.frontier.is_empty() {
                out.unknown(
                    "argument evidence",
                    "argument has missing or restricted inputs",
                    &[arg],
                );
                if unified {
                    proof.finish(out);
                }
                continue;
            }
            let result = (|| -> Result<Vec<Standing>> {
                ensure!(
                    premises.frontier.is_empty(),
                    "argument has missing or restricted inputs"
                );
                let a = argument?;
                ensure!(
                    a.subject == c.subject && a.scope == c.scope && a.one("claim")? == q.target,
                    "argument targets a different claim"
                );
                if !input_corrections.is_empty() {
                    // Keep the full-provenance requirement when replaying rules-3 receipts.
                    if !corrections.scoped {
                        out.frontier.extend(evidence.frontier.keys());
                        ensure!(
                            evidence.frontier.is_empty(),
                            "input dependencies are incomplete"
                        );
                    }
                    let evidence_view = view.evidence_view();
                    let mut pending = false;
                    for entry in &input_corrections {
                        let inputs = [entry.id, entry.signature, arg];
                        match entry
                            .correction
                            .exposure(&evidence_view, &[arg], &evidence)?
                        {
                            CorrectionImpact::Affected => {
                                out.applicable_notices.insert(entry.id);
                                out.check(
                                    "input correction applicability",
                                    Status::Pass,
                                    "admitted notice overlaps a declared source dependency",
                                    &inputs,
                                );
                                pending = true;
                            }
                            CorrectionImpact::Open => {
                                out.frontier.extend(evidence.frontier.keys());
                                out.unknown(
                                    "input correction applicability",
                                    "declared input coverage cannot exclude this correction",
                                    &inputs,
                                );
                                pending = true;
                            }
                            CorrectionImpact::Outside => {
                                *correction_exclusions.entry(entry.id).or_default() += 1;
                                if q.required_notices
                                    .iter()
                                    .any(|id| view.aliases.equivalent(*id, entry.id))
                                {
                                    out.check(
                                        "input correction applicability",
                                        Status::NotApplicable,
                                        "recorded source dependencies exclude the corrected scope",
                                        &inputs,
                                    );
                                }
                            }
                        }
                    }
                    ensure!(!pending, "admitted input correction requires reassessment");
                }
                let measurement = MeasurementUse::for_argument(
                    a,
                    |id| view.inventory.documents.get(&id),
                    withdrawal_rules,
                )
                .unwrap_or_default();
                ensure!(
                    !view.challenged(&c.scope, &premises.visited, measurement, out, withdrawals)?,
                    "argument under an admitted notice"
                );
                let results = view.warrant(&c, a, &mut proof, out, withdrawals)?;
                proof.require_source()?;
                Ok(results)
            })();
            match result {
                Ok(results) => {
                    let supported = results
                        .iter()
                        .any(|r| matches!(r, Standing::Supported | Standing::Contested));
                    let refuted = results
                        .iter()
                        .any(|r| matches!(r, Standing::Refuted | Standing::Contested));
                    pro |= supported;
                    con |= refuted;
                    if !score {
                        proof.result = Some(Standing::both(supported, refuted));
                    }
                }
                Err(e) => out.unknown("argument warrant", &e.to_string(), &[arg]),
            }
            if unified {
                proof.finish(out);
            } else {
                out.warrant_reviews.extend(proof.reviews);
            }
        }
        if rules.notice_coverage.is_some() && !q.arguments.is_empty() {
            for entry in &input_corrections {
                if correction_exclusions.get(&entry.id) == Some(&q.arguments.len())
                    && !q
                        .required_notices
                        .iter()
                        .any(|id| view.aliases.equivalent(*id, entry.id))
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
        for &notice in &q.required_notices {
            let endpoints = view.aliases.endpoints(notice);
            let applies = !endpoints.is_disjoint(&out.applicable_notices);
            let excluded = rules.resolve_required_withdrawals
                && out.frontier.is_empty()
                && if view.inventory.notices.is_disjoint(&endpoints) {
                    out.legacy_excludes_non_notice(&endpoints)
                } else {
                    withdrawals.excludes_notice(&endpoints)
                };
            let input_excluded = out.frontier.is_empty()
                && !q.arguments.is_empty()
                && endpoints
                    .iter()
                    .any(|id| correction_exclusions.get(id) == Some(&q.arguments.len()));
            ensure!(
                applies || excluded || input_excluded,
                "required notice applicability unknown"
            );
        }
        if let Some(now) = q.current_at {
            let max_age: u64 = view.policy.field("max_age")?;
            let sources: Vec<String> = view.policy.field("required_sources")?;
            ensure!(!sources.is_empty(), "no current authority named");
            for source in sources {
                let mut fresh = false;
                for (&id, d) in &view.inventory.documents {
                    if d.subject == source
                        && matches!(
                            notice_coverage::search_role(d),
                            notice_coverage::SearchRole::Freshness
                        )
                        && let Ok(time) = d.field::<u64>("time")
                        && time <= now
                        && now - time <= max_age
                        && let Ok(h) = d.one("inventory")
                        && let Ok(inventory) = store.linked_snapshot_in(horizon, h, rules.manifests)
                        && inventory.source == source
                        && horizon.covers(&inventory)?
                        && let Ok(sig) =
                            view.signed(id, notice_coverage::FRESHNESS_SCOPE, "horizon")
                    {
                        out.check(
                            "notice freshness",
                            Status::Pass,
                            "signed, available authority inventory within permitted age",
                            &[id, h, sig],
                        );
                        fresh = true;
                        break;
                    }
                }
                ensure!(
                    fresh,
                    "required notice authority unavailable or stale: {source}"
                )
            }
        }
        out.horizon_complete = true;
        if !score {
            out.result = Some(Standing::both(pro, con));
            if pro && con {
                out.obligations
                    .insert("adjudicate competing admissible accounts".into());
            }
            if !pro && !con {
                out.obligations
                    .insert("no decisive admitted argument".into());
            }
        }
        Ok(())
    })();
    if let Err(e) = run {
        out.unknown("query completeness", &e.to_string(), &[q.target, q.policy]);
    }
    Ok(assessment)
}
impl Archive {
    /// Assess the selected head using bounded inventory pages and store its receipt atomically.
    pub fn assess_and_deposit(
        &self,
        head: Id,
        query: &Query,
        format: Format,
    ) -> Result<(Id, Receipt)> {
        check_receipt_budget(query)?;
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.db,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let horizon = self.inventory_reader(head)?;
        let receipt = assess_in(
            self,
            &horizon,
            query,
            EVALUATOR_ID,
            &mut ReadInventory::default(),
        )?
        .receipt;
        let id = deposit_receipt_in(self, &horizon, query, &receipt, format, EVALUATOR_ID, None)?;
        transaction.commit()?;
        Ok((id, receipt))
    }
}

pub fn deposit_receipt(
    store: &Archive,
    s: &Snapshot,
    q: &Query,
    r: &Receipt,
    f: Format,
) -> Result<Id> {
    deposit_receipt_for_evaluator(store, s, q, r, f, EVALUATOR_ID, None)
}
pub(crate) fn deposit_receipt_for_evaluator(
    store: &Archive,
    s: &Snapshot,
    q: &Query,
    r: &Receipt,
    f: Format,
    evaluator: &str,
    predecessor: Option<Id>,
) -> Result<Id> {
    deposit_receipt_in(
        store,
        &InventoryReader::materialized(store, s),
        q,
        r,
        f,
        evaluator,
        predecessor,
    )
}

fn deposit_receipt_in(
    store: &Archive,
    horizon: &InventoryReader<'_>,
    q: &Query,
    r: &Receipt,
    f: Format,
    evaluator: &str,
    predecessor: Option<Id>,
) -> Result<Id> {
    check_receipt_budget(q)?;
    // Reassessment already owns the transaction for its predecessor and successor.
    let transaction = if store.db.is_autocommit() {
        Some(rusqlite::Transaction::new_unchecked(
            &store.db,
            rusqlite::TransactionBehavior::Immediate,
        )?)
    } else {
        None
    };
    let snapshot_id = horizon.deposit_manifest()?;
    let id = store.document(
        &receipt_document(horizon, snapshot_id, q, r, evaluator, predecessor)?,
        f,
        Id::blob(PUBLIC),
    )?;
    if let Some(transaction) = transaction {
        transaction.commit()?;
    }
    Ok(id)
}
pub(crate) fn receipt_document(
    horizon: &InventoryReader<'_>,
    snapshot_id: Id,
    q: &Query,
    r: &Receipt,
    evaluator: &str,
    predecessor: Option<Id>,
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
    if evaluator == EVALUATOR_ID {
        for citation in r.contributing_sources() {
            let mut witness = link("source-witness", citation.record);
            witness.qualifier = citation.source.to_string();
            edges.push(witness);
        }
    }
    edges.extend(r.dependencies.iter().map(|x| link("dependency", *x)));
    edges.extend(r.visible_notices.iter().map(|x| link("visible-notice", *x)));
    edges.extend(
        q.previous_receipts
            .iter()
            .map(|id| link("previous-receipt", *id)),
    );
    edges.extend(predecessor.map(|id| link("reassessed-from", id)));
    edges.extend(q.mappings.iter().map(|x| link("mapping", *x)));
    edges.extend(
        q.required_notices
            .iter()
            .map(|x| link("required-notice", *x)),
    );
    let claim = horizon.read(q.target).ok();
    let subject = claim.as_ref().map_or("opaque target", |c| &c.subject);
    let scope = claim
        .as_ref()
        .map_or("unresolved interpretation", |c| &c.scope);
    let fields = json!({
        "predicate": claim.as_ref().and_then(|c|c.field::<String>("predicate").ok()).unwrap_or_else(||"uninterpreted".into()),
        "result": r.result,
        "original_transcript": r,
        "original_query": q,
        "evaluator": evaluator,
    });
    Document::new(Kind::Assessment, subject, scope, fields, edges)
}
