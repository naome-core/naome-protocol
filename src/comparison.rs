//! Signed comparisons share a sealed method, a witness and a recipient policy.
use crate::{
    profile::{Document, Kind, Link, PublicKey, link},
    science::{self, MAX_ITEMS, Problem, label as name},
    store::{Archive, InventoryReader, ReadBudget, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const DEFINED_STUDY: &str = "defined-study";
pub const EVIDENCE_COMPARISON: &str = "evidence-comparison";

/// The recipient selects the required guarantees independently of the sender.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum ComparisonRule {
    DefinedStudy,
    EvidenceComparison,
}

impl ComparisonRule {
    fn name(self) -> &'static str {
        match self {
            Self::DefinedStudy => DEFINED_STUDY,
            Self::EvidenceComparison => EVIDENCE_COMPARISON,
        }
    }

    fn witness(self) -> &'static str {
        match self {
            Self::DefinedStudy => "trial-controller",
            Self::EvidenceComparison => "comparison-witness",
        }
    }
}

pub(crate) fn is_trial_result(report: &Document) -> Result<bool> {
    // A comparison declares its rule and binds the signed observation.
    // Keep rejecting reissued evidence with a missing or unknown rule.
    let study = match report.text_field("rule") {
        Some(DEFINED_STUDY) => true,
        Some(EVIDENCE_COMPARISON) => false,
        _ if report.roles("assessment-evidence").next().is_none() => return Ok(false),
        _ => anyhow::bail!("unsupported comparison rule"),
    };
    for role in [
        "plan",
        "policy",
        "comparison",
        "signature",
        "assessment-evidence",
    ] {
        report.one(role)?;
    }
    if study {
        report.one("protected")?;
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

crate::profile::unique_json::json_object! {
    #[derive(Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct Comparison {
        pub plan: Id,
        pub sealed_head: Id,
        pub observation: Id,
        pub signature: Id,
    }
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
    pub schedule: Option<BTreeMap<&'a str, usize>>,
    #[serde(skip)]
    pub comparison: Id,
    #[serde(skip)]
    pub check: Option<Id>,
    #[serde(skip)]
    pub criterion: Option<Id>,
    #[serde(skip)]
    pub budget: usize,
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

crate::profile::unique_json::json_object! {
    #[derive(serde::Serialize)]
    #[serde(deny_unknown_fields)]
    struct Choice {
        selected: Vec<String>,
        #[serde(deserialize_with = "crate::profile::unique_json::value")]
        result: Value,
    }
}

impl<'a> Study<'a> {
    /// Check every reported cost, including rows the chosen program may ignore.
    fn validate(&self, held: &BTreeSet<Id>) -> Result<(usize, BTreeSet<&'a str>)> {
        use TrialRejection::*;
        let rows = self.observations;
        let mut remaining = self.limits.clone();
        ensure!(!rows.is_empty(), IncompleteStudy);
        ensure!(
            rows.len() <= self.budget && self.budget <= crate::evaluation::MAX_EVALUATION_STEPS,
            Problem::Limit
        );
        if let Some(order) = &self.schedule {
            ensure!(
                self.tasks.len().checked_mul(order.len()) == Some(rows.len()),
                IncompletePairedResults
            );
        }
        let mut ids = BTreeSet::new();
        let mut tested = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for (index, row) in rows.iter().enumerate() {
            ensure!(row.is_object(), InvalidStudyObservation { index });
            let entry = Observation::deserialize(row).context(InvalidStudyObservation { index })?;
            ensure!(
                name(entry.id) && ids.insert(entry.id) && held.contains(&entry.task),
                InvalidStudyObservation { index }
            );
            let available = remaining
                .get_mut(entry.arm)
                .context(InvalidStudyObservation { index })?;
            if let Some(order) = &self.schedule {
                let index_in_manifest = index / order.len();
                let task = self.tasks[index_in_manifest];
                ensure!(
                    entry.task == task && order[entry.arm] == index % order.len(),
                    InvalidTrialPair {
                        index: index_in_manifest,
                        task
                    }
                );
            }
            seen.insert(entry.arm);
            tested.insert(entry.task);
            ensure!(available.keys().eq(entry.costs.keys()), TrialBudgetMismatch);
            for (left, cost) in available.values_mut().zip(entry.costs.into_values()) {
                *left = left.checked_sub(cost).context(TrialBudgetMismatch)?;
            }
        }
        if self.schedule.is_some() {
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
        self.compare_registered(view, request, keys, policy, ComparisonRule::DefinedStudy)
    }

    /// Require the exact rule on the sealed plan. A general comparison makes
    /// no assertion of concealment, independence or equal resource use.
    pub fn compare_registered(
        &self,
        view: &Snapshot,
        request: &Comparison,
        keys: &BTreeSet<PublicKey>,
        policy: Id,
        rule: ComparisonRule,
    ) -> Result<Id> {
        self.with_read_view(|| self.evaluate_comparison(view, request, keys, policy, rule))
    }

    fn evaluate_comparison(
        &self,
        view: &Snapshot,
        request: &Comparison,
        keys: &BTreeSet<PublicKey>,
        policy: Id,
        rule: ComparisonRule,
    ) -> Result<Id> {
        use TrialRejection::*;
        let inventory = InventoryReader::materialized(self, view);
        let sealed = inventory
            .study_cut(request.sealed_head)
            .context(InvalidPrecommitment)?;
        ensure!(
            sealed.objects.contains(&request.plan)
                && sealed.objects.is_subset(&view.objects)
                && !sealed.objects.contains(&request.observation)
                && !sealed.objects.contains(&request.signature),
            InvalidPrecommitment
        );
        let before = InventoryReader::materialized(self, &sealed);
        let plan = before.read(request.plan).context(InvalidPrecommitment)?;
        let report = inventory
            .read(request.observation)
            .context(TrialProtocolMismatch)?;
        ensure!(
            plan.kind == Kind::Plan
                && plan.text_field("rule") == Some(rule.name())
                && report.kind == Kind::Occurrence
                && report.unqualified("plan").ok().flatten() == Some(request.plan)
                && report.unqualified("sealed-head").ok().flatten() == Some(request.sealed_head)
                && report.same_context(&plan),
            TrialProtocolMismatch
        );
        let signer = inventory
            .read(request.signature)
            .context(UntrustedTrialController)?
            .attested_by(request.observation, &plan.scope, rule.witness(), Some(keys))
            .context(UntrustedTrialController)?;
        let comparison = plan.one("comparison").context(TrialProtocolMismatch)?;
        let budget = plan
            .field("comparison_budget")
            .context(TrialProtocolMismatch)?;
        let mut bytes = ReadBudget::new(crate::evaluation::default_byte_limit());
        let mut links = vec![
            link("plan", request.plan),
            link("assessment-evidence", request.observation),
            link("signature", request.signature),
            link("policy", policy),
        ];
        if rule == ComparisonRule::EvidenceComparison {
            ensure!(
                plan.inputs.len() == 1
                    && plan.inputs[0].qualifier.is_empty()
                    && plan
                        .fields
                        .keys()
                        .all(|k| matches!(k.as_str(), "rule" | "comparison_budget" | "design"))
                    && report.fields.is_empty()
                    && report.inputs.iter().all(|edge| match edge.role.as_str() {
                        "input" => name(&edge.qualifier),
                        "plan" | "sealed-head" => true,
                        _ => false,
                    }),
                TrialProtocolMismatch
            );
            let grants = inventory
                .read_bounded(policy, &mut bytes)
                .context(Problem::Unavailable(policy))?;
            let calculation = science::compare_evidence(
                &before, &inventory, &grants, &plan, &report, budget, &mut bytes,
            )?;
            links.push(link("comparison", comparison));
            let result = Document::new(
                Kind::Derivation,
                &plan.subject,
                &plan.scope,
                json!({"rule": rule.name(), "calculation": calculation}),
                links,
            )?;
            return inventory.deposit_derived(&result, &mut bytes, Some(&sealed));
        }
        ensure!(
            report.inputs.iter().all(|e| matches!(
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
                )),
            TrialProtocolMismatch
        );
        let protected = plan.one("protected").context(InvalidTrialManifest)?;
        let manifest = before.read(protected).context(InvalidTrialManifest)?;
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
        let roles = before.check_trial_independence(&plan, signer, &arms, &held)?;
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
        let check = plan
            .optional("study-check")
            .context(TrialProtocolMismatch)?;
        let criterion = plan.optional("criterion").context(TrialProtocolMismatch)?;
        links.extend([link("protected", protected), link("comparison", comparison)]);
        links.extend(check.map(|id| link("study-check", id)));
        links.extend(criterion.map(|id| link("criterion", id)));
        let rows = report
            .fields
            .get("observations")
            .and_then(Value::as_array)
            .context(IncompleteStudy)?;
        let design = plan.fields.get("design").context(TrialProtocolMismatch)?;
        ensure!(
            arms.keys().eq(caps.keys())
                && caps
                    .values()
                    .all(|m| !m.is_empty() && m.keys().all(|k| name(k))),
            TrialBudgetMismatch
        );
        // A schedule commits to one column per arm and exact resource use.
        // Check the signed rows and bind both programs against the same columns.
        let schedule = if let Some(labels) = schedule {
            ensure!(labels.len() == arms.len(), TrialPairingMismatch);
            let columns: BTreeMap<_, _> = labels.into_iter().zip(0..).collect();
            ensure!(columns.keys().eq(arms.keys()), TrialPairingMismatch);
            Some(columns)
        } else {
            None
        };
        let data = Study {
            design,
            arms: &arms,
            limits: caps,
            tasks,
            observations: rows,
            schedule,
            comparison,
            check,
            criterion,
            budget,
        };
        let (tested, mut seen) = data.validate(&held)?;
        let grants = inventory
            .read_bounded(policy, &mut bytes)
            .context(Problem::Unavailable(policy))?;
        let (calculation, output) =
            science::compare_study(&before, &grants, &plan, data, &mut bytes)?;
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
}

impl InventoryReader<'_> {
    fn check_trial_independence(
        &self,
        plan: &Document,
        signer: PublicKey,
        arms: &BTreeMap<&str, Id>,
        held: &BTreeSet<Id>,
    ) -> Result<BTreeSet<String>> {
        use TrialRejection::*;
        for &id in arms.values() {
            let item = self.read(id).context(TrialProtocolMismatch)?;
            ensure!(
                item.kind == Kind::Profile && item.scope == science::SCOPE,
                TrialProtocolMismatch
            );
            let responsible = item
                .one("responsible")
                .context(TrialControlNotIndependent)?;
            let key = self
                .resolve(responsible)
                .context(TrialControlNotIndependent)?
                .0;
            let owner = std::str::from_utf8(&key)
                .ok()
                .and_then(|s| PublicKey::canonical(s).ok())
                .context(TrialControlNotIndependent)?;
            ensure!(owner != signer, TrialControlNotIndependent);
        }
        let roles = plan
            .field::<crate::profile::unique_json::UniqueSet<String>>("independent_roles")
            .context(TrialProtocolMismatch)?
            .0;
        ensure!(
            !roles.is_empty() && roles.iter().all(|role| !role.trim().is_empty()),
            anyhow::Error::new(TrialProtocolMismatch).context("missing independence roles")
        );
        let roots: Vec<_> = arms.values().copied().collect();
        let methods = self.explain(
            &roots,
            "read",
            self.member_count(),
            crate::store::EVIDENCE_DEPTH,
        );
        ensure!(
            methods.frontier.is_empty(),
            anyhow::Error::new(TrialProtocolMismatch)
                .context("unknown method dependencies at precommitment")
        );
        for &task in held {
            ensure!(
                !methods.visited.contains(&task),
                anyhow::Error::new(ProtectedTaskExposure)
                    .context("protected task in method dependencies")
            );
            let evidence = self.explain(
                &[task],
                "read",
                self.member_count(),
                crate::store::EVIDENCE_DEPTH,
            );
            ensure!(
                evidence.frontier.is_empty(),
                anyhow::Error::new(InvalidTrialManifest).context("unknown protected task lineage")
            );
            let mut found = BTreeSet::new();
            for id in evidence.visited.iter().filter(|id| id.is_record()) {
                for edge in self.read(*id).context(InvalidTrialManifest)?.inputs {
                    if roles.contains(&edge.role) {
                        ensure!(
                            !methods.visited.contains(&edge.target),
                            anyhow::Error::new(ProtectedTaskExposure).context(format!(
                                "shared method and protected {} evidence: {}",
                                edge.role, edge.target
                            ))
                        );
                        found.insert(edge.role);
                    }
                }
            }
            ensure!(
                roles.is_subset(&found),
                anyhow::Error::new(InvalidTrialManifest)
                    .context("protected task lacks a declared independence role")
            );
        }
        Ok(roles)
    }
}
