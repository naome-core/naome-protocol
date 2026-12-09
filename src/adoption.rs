use crate::{
    profile::{Document, Kind, PublicKey, RESEARCH_POLICY, link, verify_attestation},
    store::{Archive, ByteBudget, InventoryReader, Snapshot},
    wire::Id,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const PAIRED_COUNT: &str = "paired-count";

/// Trial results must declare a supported rule and bind its observation before reuse.
pub(crate) fn is_trial_result(decision: &Document) -> Result<bool> {
    let rule = decision
        .fields
        .get("rule")
        .and_then(serde_json::Value::as_str);
    if !decision.fields.contains_key("adopted")
        && decision.roles("assessment-evidence").next().is_none()
        && rule != Some(PAIRED_COUNT)
    {
        return Ok(false);
    }
    ensure!(rule == Some(PAIRED_COUNT), "unsupported adoption rule");
    decision.one("assessment-evidence")?;
    Ok(true)
}

#[derive(Debug)]
pub struct EmptyAdoptionField(pub &'static str);

impl std::fmt::Display for EmptyAdoptionField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "empty adoption {}", self.0)
    }
}

impl std::error::Error for EmptyAdoptionField {}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adoption {
    pub plan: Id,
    pub sealed_head: Id,
    pub observation: Id,
    pub signature: Id,
}
impl Archive {
    /// Evaluate the registered paired-count rule. The caller pins the controller's key independently.
    pub fn adoption(
        &self,
        s: &Snapshot,
        request: &Adoption,
        keys: &BTreeSet<PublicKey>,
    ) -> Result<Id> {
        let transaction = self
            .db
            .is_autocommit()
            .then(|| self.db.unchecked_transaction())
            .transpose()?;
        let plan = self.read(s, request.plan, "read")?;
        let o = self.read(s, request.observation, "read")?;
        let mut sealed = self.head(request.sealed_head)?;
        ensure!(
            sealed.objects.contains(&request.plan)
                && sealed.objects.is_subset(&s.objects)
                && !sealed.objects.contains(&request.observation),
            "invalid precommitment horizon"
        );
        let rule: String = plan.field("rule")?;
        ensure!(
            plan.kind == Kind::Plan
                && rule == PAIRED_COUNT
                && o.kind == Kind::Occurrence
                && o.one("plan")? == request.plan
                && o.one("sealed-head")? == request.sealed_head
                && o.scope == plan.scope,
            "trial protocol mismatch"
        );
        let attestation = self.read(s, request.signature, "read")?;
        verify_attestation(
            &attestation,
            request.observation,
            &plan.scope,
            "trial-controller",
            RESEARCH_POLICY,
            keys,
        )?;
        let candidate = plan.one("candidate")?;
        let parent = plan.one("parent")?;
        let model = self.read(s, candidate, "read")?;
        let baseline = self.read(s, parent, "read")?;
        let trial_signer = attestation.subject.parse::<PublicKey>()?;
        // A controller may be named directly or identified by its Ed25519 key.
        ensure!(
            candidate != parent
                && model.kind == Kind::Model
                && baseline.kind == Kind::Model
                && model.one("parent")? == parent
                && model.field::<String>("controller")?.parse().ok() != Some(trial_signer)
                && baseline.field::<String>("controller")?.parse().ok() != Some(trial_signer),
            "independent trial control not established"
        );
        let protected = plan.one("protected")?;
        ensure!(
            o.one("candidate")? == candidate
                && o.one("parent")? == parent
                && o.one("protected")? == protected
                && o.field::<bool>("concealed_until_test")?
                && o.field::<u64>("previous_exposures")? == 0,
            "protected evaluation or pairing mismatch"
        );
        let arm_budget: BTreeMap<String, u64> = plan.field("per_arm_budget")?;
        ensure!(
            !arm_budget.is_empty()
                && o.field::<BTreeMap<String, u64>>("candidate_budget")? == arm_budget
                && o.field::<BTreeMap<String, u64>>("parent_budget")? == arm_budget,
            "resource mismatch"
        );
        let tasks = self.read(s, protected, "read")?;
        ensure!(tasks.kind == Kind::Manifest, "expected trial manifests");
        let held: BTreeSet<_> = tasks.roles("task").collect();
        ensure!(
            !held.is_empty() && held.len() == tasks.roles("task").count(),
            "missing or duplicated protected tasks"
        );
        InventoryReader::materialized(self, s).inherit_access_into(&mut sealed)?;
        self.read(&sealed, request.plan, "read")?;
        let roles = self.check_trial_independence(&sealed, &plan, candidate, protected, &held)?;
        let candidate_wins: BTreeSet<Id> = o.roles("candidate-success").collect();
        let parent_wins: BTreeSet<Id> = o.roles("parent-success").collect();
        ensure!(
            candidate_wins.is_subset(&held)
                && parent_wins.is_subset(&held)
                && o.field::<u64>("completed_per_arm")? == held.len() as u64,
            "incomplete paired results"
        );
        let use_range: String = plan.field("use_range")?;
        let reassess_when: String = plan.field("reassess_when")?;
        ensure!(
            !use_range.trim().is_empty(),
            EmptyAdoptionField("use_range")
        );
        ensure!(
            !reassess_when.trim().is_empty(),
            EmptyAdoptionField("reassess_when")
        );
        let required = plan.field::<usize>("minimum_gain")?;
        let accepted = candidate_wins.len() > parent_wins.len()
            && candidate_wins.len() - parent_wins.len() >= required;
        let decision = Document::new(
            Kind::Decision,
            &model.subject,
            &plan.scope,
            json!({
                "adopted": accepted,
                "use_range": use_range,
                "reassess_when": reassess_when,
                "tested": held.len(),
                "independent_roles": roles,
                "rule": rule,
                "candidate_successes": candidate_wins.len(),
                "parent_successes": parent_wins.len(),
                "regressions": parent_wins.difference(&candidate_wins).count(),
                "basis": "signed paired counts on the named finite collection",
            }),
            [
                link("plan", request.plan),
                link("assessment-evidence", request.observation),
                link("signature", request.signature),
                link("candidate", candidate),
                link("rollback", parent),
            ]
            .into_iter()
            .chain(
                model
                    .roles("training")
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .map(|id| link("training", id)),
            )
            .chain([link("protected", protected)])
            .collect(),
        )?;
        let id = InventoryReader::materialized(self, s).deposit_derived(
            &decision,
            &mut ByteBudget::new(crate::evaluation::default_byte_limit()),
            Some(&sealed),
        )?;
        if let Some(transaction) = transaction {
            transaction.commit()?;
        }
        Ok(id)
    }

    fn check_trial_independence(
        &self,
        sealed: &Snapshot,
        plan: &Document,
        candidate: Id,
        protected: Id,
        held: &BTreeSet<Id>,
    ) -> Result<BTreeSet<String>> {
        let roles: BTreeSet<String> = plan.field("independent_roles")?;
        ensure!(
            !roles.is_empty() && roles.iter().all(|role| !role.trim().is_empty()),
            "missing independence roles"
        );
        // Every input used to establish the separation must be readable at precommitment.
        for id in [plan.one("candidate")?, plan.one("parent")?, protected] {
            self.read(sealed, id, "read")?;
        }
        // A successor inherits training exposure along model-parent links. Evaluation and
        // rollback references are not evidence that a model trained on their contents.
        let mut pending = vec![candidate];
        let mut models = BTreeSet::new();
        let mut training = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if models.insert(id) {
                let model = self.read(sealed, id, "read")?;
                ensure!(
                    model.kind == Kind::Model,
                    "invalid model ancestry at precommitment"
                );
                let mut manifests = model.roles("training").peekable();
                ensure!(
                    manifests.peek().is_some(),
                    "missing training manifest in model ancestry at precommitment"
                );
                for manifest in manifests {
                    ensure!(
                        self.read(sealed, manifest, "read")?.kind == Kind::Manifest,
                        "invalid training manifest in model ancestry"
                    );
                    training.insert(manifest);
                }
                pending.extend(model.roles("parent"));
            }
        }
        let roots: Vec<_> = training.into_iter().collect();
        let train = self.explain(sealed, &roots, "read", sealed.objects.len(), 48);
        ensure!(
            train.frontier.is_empty(),
            "unknown training lineage at precommitment"
        );
        for &task in held {
            ensure!(
                !train.visited.contains(&task),
                "protected task in training lineage"
            );
            let evidence = self.explain(sealed, &[task], "read", sealed.objects.len(), 48);
            ensure!(
                evidence.frontier.is_empty(),
                "unknown protected task lineage"
            );
            let mut found = BTreeSet::new();
            for id in evidence.visited.iter().filter(|id| id.is_record()) {
                for edge in self.read(sealed, *id, "read")?.inputs {
                    if roles.contains(&edge.role) {
                        ensure!(
                            !train.visited.contains(&edge.target),
                            "shared training and protected {} evidence: {}",
                            edge.role,
                            edge.target
                        );
                        found.insert(edge.role);
                    }
                }
            }
            ensure!(
                roles.is_subset(&found),
                "protected task lacks a declared independence role"
            );
        }
        Ok(roles)
    }
}
