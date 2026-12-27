//! Registered studies share one signed log, exposure checks and recipient policy.
use crate::{
    profile::{Document, Kind, Link, PublicKey, RESEARCH_POLICY, link, verify_attestation},
    science::{self, MAX_ITEMS, Problem, label as name},
    store::{Archive, InventoryReader, ReadBudget, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const DEFINED_STUDY: &str = "defined-study";

pub(crate) fn is_trial_result(report: &Document) -> Result<bool> {
    let metric = report.fields.contains_key("criterion_met");
    let registered = report.text_field("rule") == Some(DEFINED_STUDY);
    if !metric && !registered && report.roles("assessment-evidence").next().is_none() {
        return Ok(false);
    }
    ensure!(registered, "unsupported comparison rule");
    for role in [
        "plan",
        "policy",
        "comparison",
        "protected",
        "signature",
        "assessment-evidence",
    ] {
        report.one(role)?;
    }
    if !metric {
        report.one("study-check")?;
    }
    Ok(true)
}

#[derive(thiserror::Error, Debug)]
#[error("empty comparison {0}")]
pub struct EmptyComparisonField(pub &'static str);

/// Invalid evidence is distinct from a comparison that fails a registered criterion.
#[derive(thiserror::Error, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum TrialRejection {
    #[error("invalid precommitment horizon")]
    InvalidPrecommitment,
    #[error("trial protocol mismatch")]
    TrialProtocolMismatch,
    #[error("untrusted trial controller")]
    UntrustedTrialController,
    #[error("independent trial control not established")]
    TrialControlNotIndependent,
    #[error("trial arms or protected manifest differ from the plan")]
    TrialPairingMismatch,
    #[error("protected tasks were exposed or concealment is unconfirmed")]
    ProtectedTaskExposure,
    #[error("resource mismatch")]
    TrialBudgetMismatch,
    #[error("missing or duplicated protected tasks")]
    InvalidTrialManifest,
    #[error("incomplete paired results")]
    IncompletePairedResults,
    #[error("invalid pair at index {index} for protected task {task}")]
    InvalidTrialPair { index: usize, task: Id },
    #[error("invalid study observation at index {index}")]
    InvalidStudyObservation { index: usize },
    #[error("study does not meet its registered acceptance criteria")]
    IncompleteStudy,
    #[error("selection is inconsistent with the observed study arms")]
    InvalidStudySelection,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    pub plan: Id,
    pub sealed_head: Id,
    pub observation: Id,
    pub signature: Id,
}
type Resources = BTreeMap<String, u64>;

#[derive(Serialize)]
pub(crate) struct Study<'a> {
    design: &'a Value,
    pub arms: &'a BTreeMap<&'a str, Id>,
    limits: BTreeMap<&'a str, Resources>,
    tasks: Vec<Id>,
    pub observations: &'a [Value],
    #[serde(skip)]
    pub schedule: Option<Vec<&'a str>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation<'a> {
    id: &'a str,
    task: Id,
    arm: &'a str,
    costs: Resources,
    #[serde(rename = "value")]
    _value: serde::de::IgnoredAny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Choice {
    selected: Vec<String>,
    #[serde(deserialize_with = "crate::profile::unique_json::value")]
    result: Value,
}

impl<'a> Study<'a> {
    /// Check every reported cost, including rows the chosen program may ignore.
    fn validate(&self, held: &BTreeSet<Id>, budget: usize) -> Result<(usize, BTreeSet<&'a str>)> {
        use TrialRejection::*;
        let (arms, caps, tasks, rows, schedule) = (
            self.arms,
            &self.limits,
            &self.tasks,
            self.observations,
            &self.schedule,
        );
        ensure!(
            arms.keys().eq(caps.keys())
                && caps
                    .values()
                    .all(|m| !m.is_empty() && m.keys().all(|k| name(k))),
            TrialBudgetMismatch
        );
        // A schedule names every arm once per task, in the registered order.
        // It also commits to exact resource use. Otherwise limits are ceilings.
        if let Some(order) = schedule {
            ensure!(
                order.len() == arms.len()
                    && order
                        .iter()
                        .copied()
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .eq(arms.keys().copied()),
                TrialPairingMismatch
            );
        }
        let mut remaining = caps.clone();
        ensure!(!rows.is_empty(), IncompleteStudy);
        ensure!(
            rows.len() <= budget && budget <= crate::evaluation::MAX_EVALUATION_STEPS,
            Problem::Limit
        );
        if let Some(order) = schedule {
            ensure!(
                tasks.len().checked_mul(order.len()) == Some(rows.len()),
                IncompletePairedResults
            );
        }
        let mut ids = BTreeSet::new();
        let mut tested = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for (index, row) in rows.iter().enumerate() {
            let entry = Observation::deserialize(row).context(InvalidStudyObservation { index })?;
            ensure!(
                name(entry.id)
                    && ids.insert(entry.id)
                    && held.contains(&entry.task)
                    && arms.contains_key(entry.arm),
                InvalidStudyObservation { index }
            );
            if let Some(order) = schedule {
                let index_in_manifest = index / order.len();
                let task = tasks[index_in_manifest];
                ensure!(
                    entry.task == task && entry.arm == order[index % order.len()],
                    InvalidTrialPair {
                        index: index_in_manifest,
                        task
                    }
                );
            }
            seen.insert(entry.arm);
            tested.insert(entry.task);
            let available = remaining.get_mut(entry.arm).context(TrialBudgetMismatch)?;
            ensure!(available.keys().eq(entry.costs.keys()), TrialBudgetMismatch);
            for (resource, cost) in entry.costs {
                let left = available.get_mut(&resource).context(TrialBudgetMismatch)?;
                *left = left.checked_sub(cost).context(TrialBudgetMismatch)?;
            }
        }
        if schedule.is_some() {
            ensure!(
                remaining
                    .values()
                    .all(|resources| resources.values().all(|n| *n == 0)),
                TrialBudgetMismatch
            );
        }
        Ok((tested.len(), seen))
    }
}

impl Archive {
    /// Verify the precommitment and evaluate its registered programs using
    /// the recipient's own policy and independently pinned controller keys.
    pub fn compare_with_policy(
        &self,
        view: &Snapshot,
        request: &Comparison,
        keys: &BTreeSet<PublicKey>,
        policy: Id,
    ) -> Result<Id> {
        self.with_read_view(|| self.evaluate_study(view, request, keys, policy))
    }

    fn evaluate_study(
        &self,
        view: &Snapshot,
        request: &Comparison,
        keys: &BTreeSet<PublicKey>,
        policy: Id,
    ) -> Result<Id> {
        use TrialRejection::*;
        let mut sealed = self.head(request.sealed_head)?;
        ensure!(
            sealed.objects.contains(&request.plan)
                && sealed.objects.is_subset(&view.objects)
                && !sealed.objects.contains(&request.observation)
                && !sealed.objects.contains(&request.signature),
            InvalidPrecommitment
        );
        let inventory = InventoryReader::materialized(self, view);
        inventory.inherit_access_into(&mut sealed)?;
        let plan = self.read(&sealed, request.plan, "read")?;
        let report = self.read(view, request.observation, "read")?;
        ensure!(
            plan.kind == Kind::Plan
                && plan.text_field("rule") == Some(DEFINED_STUDY)
                && report.kind == Kind::Occurrence
                && report.one("plan")? == request.plan
                && report.one("sealed-head")? == request.sealed_head
                && report.same_context(&plan)
                && report.inputs.iter().all(|e| matches!(
                    e.role.as_str(),
                    "sealed-head" | "plan" | "source-input"
                ) && e.qualifier.is_empty())
                && report.fields.keys().all(|k| matches!(
                    k.as_str(),
                    "concealed_until_test" | "previous_exposures" | "observations"
                ))
                && plan.inputs.iter().all(|e| match e.role.as_str() {
                    "arm" => name(&e.qualifier),
                    "protected" | "study-check" | "criterion" | "comparison" | "question"
                    | "source-input" => e.qualifier.is_empty(),
                    _ => false,
                })
                && plan.fields.keys().all(|k| matches!(
                    k.as_str(),
                    "rule"
                        | "independent_roles"
                        | "limits"
                        | "comparison_budget"
                        | "design"
                        | "use_range"
                        | "reassess_when"
                        | "schedule"
                        | "parents"
                )),
            TrialProtocolMismatch
        );
        let attestation = self.read(view, request.signature, "read")?;
        verify_attestation(
            &attestation,
            request.observation,
            &plan.scope,
            "trial-controller",
            RESEARCH_POLICY,
            keys,
        )
        .context(UntrustedTrialController)?;
        let signer = attestation.subject.parse::<PublicKey>()?;
        let protected = plan.one("protected").context(InvalidTrialManifest)?;
        let manifest = self.read(&sealed, protected, "read")?;
        let tasks = manifest.roles("task").collect::<Vec<_>>();
        let held = tasks.iter().copied().collect::<BTreeSet<_>>();
        ensure!(
            manifest.kind == Kind::Manifest && !held.is_empty() && held.len() == tasks.len(),
            InvalidTrialManifest
        );
        let mut arms = BTreeMap::new();
        let mut unique = BTreeSet::new();
        for edge in plan.inputs.iter().filter(|e| e.role == "arm") {
            ensure!(
                arms.insert(edge.qualifier.as_str(), edge.target).is_none()
                    && unique.insert(edge.target),
                TrialProtocolMismatch
            );
        }
        ensure!((1..=MAX_ITEMS).contains(&arms.len()), Problem::Limit);
        let roles = self.check_trial_independence(&sealed, &plan, signer, &arms, &held)?;
        ensure!(
            report.field::<bool>("concealed_until_test").ok() == Some(true)
                && report.field::<u64>("previous_exposures").ok() == Some(0),
            ProtectedTaskExposure
        );
        for field in ["use_range", "reassess_when"] {
            ensure!(
                plan.text_field(field).is_some_and(|s| !s.trim().is_empty()),
                EmptyComparisonField(field)
            );
        }
        let caps: BTreeMap<&str, Resources> = plan.field("limits").context(TrialBudgetMismatch)?;
        let schedule = plan
            .fields
            .get("schedule")
            .map(Vec::<&str>::deserialize)
            .transpose()
            .context(TrialPairingMismatch)?;
        let mut links = vec![
            link("plan", request.plan),
            link("assessment-evidence", request.observation),
            link("signature", request.signature),
            link("policy", policy),
            link("protected", protected),
            link("comparison", plan.one("comparison")?),
        ];
        for role in ["study-check", "criterion"] {
            if let Some(id) = plan.optional(role)? {
                links.push(link(role, id));
            }
        }
        let rows = report
            .fields
            .get("observations")
            .and_then(Value::as_array)
            .context(IncompleteStudy)?;
        let data = Study {
            design: plan.fields.get("design").context(TrialProtocolMismatch)?,
            arms: &arms,
            limits: caps,
            tasks,
            observations: rows,
            schedule,
        };
        let budget = plan
            .field("comparison_budget")
            .context(TrialProtocolMismatch)?;
        let (tested, mut seen) = data.validate(&held, budget)?;
        if plan.fields.contains_key("parents") {
            let parents: BTreeMap<&str, &str> =
                plan.field("parents").context(TrialPairingMismatch)?;
            ensure!(
                data.schedule.is_some() && !parents.is_empty(),
                TrialPairingMismatch
            );
            for (child, parent) in parents {
                let child_id = *arms.get(child).context(TrialPairingMismatch)?;
                let parent_id = *arms.get(parent).context(TrialPairingMismatch)?;
                let successor = self.read(&sealed, child_id, "read")?;
                ensure!(
                    successor.kind == Kind::Model
                        && child != parent
                        && successor.one("parent").ok() == Some(parent_id),
                    TrialPairingMismatch
                );
                ensure!(
                    data.limits[child] == data.limits[parent],
                    TrialBudgetMismatch
                );
                links.push(Link {
                    role: "parent".into(),
                    target: parent_id,
                    qualifier: child.into(),
                });
            }
        }
        let mut bytes = ReadBudget::new(crate::evaluation::default_byte_limit());
        let grants = inventory
            .read_bounded(policy, &mut bytes)
            .context(Problem::Unavailable(policy))?;
        let (calculation, output) = science::compare_study(
            &InventoryReader::materialized(self, &sealed),
            &grants,
            &plan,
            data,
            &mut bytes,
        )?;
        let mut fields = json!({
            "rule":DEFINED_STUDY, "registered":held.len(),"tested":tested,"observations":rows.len(),
            "use_range":plan.fields["use_range"],"reassess_when":plan.fields["reassess_when"],
            "independent_roles":roles,"calculation":calculation,
        });
        if let Value::Bool(accepted) = output {
            fields["criterion_met"] = json!(accepted);
        } else {
            let choice = Choice::deserialize(output).context(InvalidStudySelection)?;
            for label in &choice.selected {
                ensure!(seen.remove(label.as_str()), InvalidStudySelection);
                links.push(Link {
                    role: "selected".into(),
                    target: arms[label.as_str()],
                    qualifier: label.clone(),
                });
            }
            fields["result"] = choice.result;
        }
        let result = Document::new(Kind::Derivation, &plan.subject, &plan.scope, fields, links)?;
        inventory.deposit_derived(&result, &mut bytes, Some(&sealed))
    }

    fn check_trial_independence(
        &self,
        sealed: &Snapshot,
        plan: &Document,
        signer: PublicKey,
        arms: &BTreeMap<&str, Id>,
        held: &BTreeSet<Id>,
    ) -> Result<BTreeSet<String>> {
        use TrialRejection::*;
        let mut pending = Vec::new();
        let mut training = BTreeSet::new();
        for &id in arms.values() {
            let item = self.read(sealed, id, "read")?;
            let owner = match item.kind {
                Kind::Model => {
                    pending.push(id);
                    item.field::<PublicKey>("controller")
                        .context(TrialControlNotIndependent)?
                }
                Kind::Profile if item.scope == science::SCOPE => {
                    training.insert(id);
                    let responsible = item
                        .one("responsible")
                        .context(TrialControlNotIndependent)?;
                    let key = self.resolve(sealed, responsible, "read")?;
                    std::str::from_utf8(&key)
                        .ok()
                        .and_then(|s| s.parse::<PublicKey>().ok())
                        .context(TrialControlNotIndependent)?
                }
                _ => bail!(TrialProtocolMismatch),
            };
            ensure!(owner != signer, TrialControlNotIndependent);
        }
        let roles: BTreeSet<String> = plan.field("independent_roles")?;
        ensure!(
            !roles.is_empty() && roles.iter().all(|role| !role.trim().is_empty()),
            "missing independence roles"
        );
        // A successor inherits training exposure along model-parent links. Evaluation references are not evidence that a model trained on their contents.
        let mut models = BTreeSet::new();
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
