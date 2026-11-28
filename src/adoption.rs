use crate::{
    migration::Equivalence,
    profile::{Document, Kind, PUBLIC, link, verify_attestation},
    store::{Archive, InventoryReader, Snapshot},
    wire::{Format, Id},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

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
        keys: &BTreeSet<String>,
        f: Format,
    ) -> Result<Id> {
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
                && matches!(rule.as_str(), "paired-count-v1" | "paired-count-v2")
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
            "research-policy-1",
            keys,
        )?;
        let candidate = plan.one("candidate")?;
        let parent = plan.one("parent")?;
        let model = self.read(s, candidate, "read")?;
        let baseline = self.read(s, parent, "read")?;
        ensure!(
            candidate != parent
                && model.kind == Kind::Model
                && baseline.kind == Kind::Model
                && model.one("parent")? == parent
                && model.field::<String>("controller")? != attestation.subject
                && baseline.field::<String>("controller")? != attestation.subject,
            "independent trial control not established"
        );
        let training = model.one("training")?;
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
        let t = self.read(s, training, "read")?;
        ensure!(
            tasks.kind == Kind::Manifest && t.kind == Kind::Manifest,
            "expected trial manifests"
        );
        let held: BTreeSet<_> = tasks.roles("task").collect();
        ensure!(
            !held.is_empty() && held.len() == tasks.roles("task").count(),
            "missing or duplicated protected tasks"
        );
        let independence = if rule == "paired-count-v2" {
            InventoryReader::materialized(self, s).inherit_access_into(&mut sealed)?;
            self.read(&sealed, request.plan, "read")?;
            Some(self.check_trial_independence(&sealed, &plan, training, protected, &held)?)
        } else {
            let train = self.explain(s, &[training], "read", s.objects.len(), 48);
            ensure!(
                train.frontier.is_empty() && held.is_disjoint(&train.visited),
                "training overlap or unknown lineage"
            );
            None
        };
        let candidate_wins: BTreeSet<Id> = o.roles("candidate-success").collect();
        let parent_wins: BTreeSet<Id> = o.roles("parent-success").collect();
        ensure!(
            candidate_wins.is_subset(&held)
                && parent_wins.is_subset(&held)
                && o.field::<u64>("completed_per_arm")? == held.len() as u64,
            "incomplete paired results"
        );
        let required = plan.field::<usize>("minimum_gain")?;
        let accepted = candidate_wins.len() > parent_wins.len()
            && candidate_wins.len() - parent_wins.len() >= required;
        let mut decision = Document::new(
            Kind::Decision,
            &model.subject,
            &plan.scope,
            json!({
                "adopted": accepted,
                "use_range": plan.field::<String>("use_range")?,
                "reassess_when": plan.field::<String>("reassess_when")?,
                "tested": held.len(),
                "candidate_successes": candidate_wins.len(),
                "parent_successes": parent_wins.len(),
                "regressions": parent_wins.difference(&candidate_wins).count(),
                "basis": "signed paired counts on the named finite collection",
            }),
            vec![
                link("plan", request.plan),
                link("assessment-evidence", request.observation),
                link("signature", request.signature),
                link("candidate", candidate),
                link("rollback", parent),
                link("training", training),
                link("protected", protected),
            ],
        )?;
        if let Some(roles) = independence {
            decision
                .fields
                .insert("independent_roles".into(), json!(roles));
            decision.fields.insert("rule".into(), json!(rule));
        }
        self.document(&decision, f, Id::blob(PUBLIC))
    }

    fn check_trial_independence(
        &self,
        sealed: &Snapshot,
        plan: &Document,
        training: Id,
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
        let mut aliases = Equivalence::default();
        for mapping in plan.roles("mapping") {
            aliases.add(self.verify_mapping(sealed, mapping)?);
        }
        let train = self.explain(sealed, &[training], "read", sealed.objects.len(), 48);
        ensure!(
            train.frontier.is_empty(),
            "unknown training lineage at precommitment"
        );
        for &task in held {
            ensure!(
                !aliases.intersects(task, &train.visited),
                "protected task in training lineage"
            );
            let evidence = self.explain(sealed, &[task], "read", sealed.objects.len(), 48);
            ensure!(
                evidence.frontier.is_empty(),
                "unknown protected task lineage"
            );
            let mut found = BTreeSet::new();
            for id in evidence.visited.iter().filter(|id| id.format().is_some()) {
                for edge in self.read(sealed, *id, "read")?.inputs {
                    if roles.contains(&edge.role) {
                        ensure!(
                            !aliases.intersects(edge.target, &train.visited),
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
