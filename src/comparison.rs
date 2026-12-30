//! A sealed program registration can bind either signed named inputs or a
//! protected observation log. Only the latter establishes experimental controls.
use crate::prelude::*;
use crate::{
    execution::{Costs, charge},
    profile::{PublicKey, link, qualified_link},
    science::{self, MAX_ITEMS, Problem, label as name},
    store::{Archive, InventoryReader, ReadBudget, Snapshot},
};
use anyhow::Error;
use serde_json::Value;

pub const TRIGGER: &str = "trigger";

impl Document {
    /// Each executable condition has an explanation on the same immutable plan.
    pub(crate) fn triggers(&self) -> Result<BTreeMap<&str, Id>> {
        ensure!(self.kind == Kind::Plan, Problem::Invalid);
        let mut rules = BTreeMap::new();
        for edge in self.links(TRIGGER) {
            let field = edge.qualifier.as_str();
            ensure!(
                name(field)
                    && self.text_field(field).is_some_and(|s| !s.trim().is_empty())
                    && edge.target.is_record()
                    && rules.insert(field, edge.target).is_none(),
                Problem::Invalid
            );
        }
        ensure!(rules.len() <= MAX_ITEMS, Problem::Limit);
        Ok(rules)
    }
}

pub const DEFINED_STUDY: &str = "defined-study";
pub const EVIDENCE_COMPARISON: &str = "evidence-comparison";

/// The recipient selects the required guarantees independently of the sender.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum ComparisonRule {
    DefinedStudy,
    EvidenceComparison,
}

pub(crate) struct Registration {
    pub method: Id,
    pub check: Option<Id>,
    pub criterion: Option<Id>,
    pub budget: usize,
}

impl Registration {
    /// The programs fetched from the sealed horizon are exactly those cited in the result.
    pub(crate) fn programs(&self) -> impl Iterator<Item = (&'static str, Id)> {
        std::iter::once(("comparison", self.method))
            .chain(self.check.map(|id| ("study-check", id)))
            .chain(self.criterion.map(|id| ("criterion", id)))
    }
}

impl ComparisonRule {
    fn profile(self) -> (&'static str, &'static str) {
        match self {
            Self::DefinedStudy => (DEFINED_STUDY, "trial-controller"),
            Self::EvidenceComparison => (EVIDENCE_COMPARISON, "comparison-witness"),
        }
    }

    /// Both rules pin one comparison and one horizon. Only a defined study
    /// registers a task schedule, and only the general rule takes named inputs.
    fn registration(self, plan: &Document, report: &Document) -> Result<Registration> {
        use TrialRejection::TrialProtocolMismatch;
        let study = self == Self::DefinedStudy;
        let plan_links = plan.inputs.iter().all(|edge| match edge.role.as_str() {
            "comparison" | "study-check" | "criterion" => edge.qualifier.is_empty(),
            "arm" => study && name(&edge.qualifier),
            TRIGGER => study && matches!(edge.qualifier.as_str(), "use_range" | "reassess_when"),
            "protected" | "question" | "source-input" | "strategy" | "previous-step" => {
                study && edge.qualifier.is_empty()
            }
            _ => false,
        });
        let evidence = report.inputs.iter().all(|edge| match edge.role.as_str() {
            "plan" | "sealed-head" => true, // already checked as single, unqualified links
            "input" => !study && name(&edge.qualifier),
            "source-input" => study && edge.qualifier.is_empty(),
            _ => false,
        });
        let design = plan.fields.keys().all(|k| match k.as_str() {
            "rule" | "comparison_budget" | "design" => true,
            "independent_roles" | "limits" | "use_range" | "reassess_when" | "schedule" => study,
            _ => false,
        });
        let readings = report.fields.keys().all(|k| match k.as_str() {
            "concealed_until_test" | "previous_exposures" | "observations" => study,
            _ => false,
        });
        ensure!(
            plan_links
                && evidence
                && design
                && readings
                && plan.optional("strategy").is_ok()
                && plan.optional("previous-step").is_ok()
                && (!plan.has_role("previous-step") || plan.has_role("strategy")),
            TrialProtocolMismatch
        );
        Ok(Registration {
            method: plan.one("comparison").context(TrialProtocolMismatch)?,
            check: plan
                .optional("study-check")
                .context(TrialProtocolMismatch)?,
            criterion: plan.optional("criterion").context(TrialProtocolMismatch)?,
            budget: plan
                .field("comparison_budget")
                .context(TrialProtocolMismatch)?,
        })
    }
}

pub(crate) fn is_trial_result(report: &Document) -> Result<bool> {
    // Either binding also protects a damaged or relabeled reissue.
    if !(report.has_role("assessment-evidence")
        || report.has_role("comparison") && report.has_role("signature"))
    {
        return Ok(false);
    }
    ensure!(
        matches!(
            report.text_field("rule"),
            Some(DEFINED_STUDY | EVIDENCE_COMPARISON)
        ),
        "unsupported comparison rule"
    );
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

json_object! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Comparison {
        pub plan: Id,
        pub sealed_head: Id,
        pub observation: Id,
        pub signature: Id,
    }
}

pub(crate) enum Observations<'a> {
    Named(&'a Document),
    Controlled(Study<'a>),
}

#[derive(Serialize)]
pub(crate) struct Study<'a> {
    design: &'a Value,
    pub arms: BTreeMap<&'a str, Id>,
    limits: BTreeMap<&'a str, Costs>,
    tasks: Vec<Id>,
    pub observations: &'a [Value],
    #[serde(skip)]
    pub schedule: Option<BTreeMap<&'a str, usize>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation<'a> {
    id: &'a str,
    task: Id,
    arm: &'a str,
    costs: Costs,
    #[serde(rename = "value")]
    _value: serde::de::IgnoredAny,
}

json_object! {
    struct Choice {
        selected: Vec<String>,
        #[serde(deserialize_with = "unique_json::value")]
        result: Value,
    }
}

impl<'a> Study<'a> {
    /// Check every reported cost, including rows the chosen program may ignore.
    fn validate(
        &self,
        held: &IdSet,
        budget: usize,
        work: &mut TrialWork,
    ) -> Result<(usize, BTreeMap<&'a str, Id>)> {
        use TrialRejection::*;
        let rows = self.observations;
        let mut remaining = self.limits.clone();
        ensure!(!rows.is_empty(), IncompleteStudy);
        ensure!(
            rows.len() <= budget && budget <= crate::evaluation::MAX_EVALUATION_STEPS,
            Problem::Limit
        );
        ensure!(
            self.schedule
                .as_ref()
                .is_none_or(|order| self.tasks.len().checked_mul(order.len()) == Some(rows.len())),
            IncompletePairedResults
        );
        let mut ids = BTreeSet::new();
        let mut tested = BTreeSet::new();
        let mut observed = BTreeMap::new();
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
            observed.insert(entry.arm, self.arms[entry.arm]);
            tested.insert(entry.task);
            charge(available, &entry.costs).context(TrialBudgetMismatch)?;
            if work.control.is_some() {
                let (n, costs) = work.reported.entry(entry.arm.to_owned()).or_default();
                *n += 1;
                for (unit, amount) in entry.costs {
                    // The preceding subtraction bounds the sum by the arm's limit.
                    *costs.entry(unit).or_default() += amount;
                }
            }
        }
        ensure!(
            self.schedule.is_none()
                || remaining
                    .into_values()
                    .flat_map(Costs::into_values)
                    .all(|n| n == 0),
            TrialBudgetMismatch
        );
        Ok((tested.len(), observed))
    }
}

impl Archive {
    /// Verify the precommitment and evaluate its registered programs using
    /// the recipient's own policy and independently pinned controller keys.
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
        let current = InventoryReader::materialized(self, view);
        self.with_read_view(|| {
            let sealed = current
                .committed_cut(request.sealed_head)
                .context(TrialRejection::InvalidPrecommitment)?;
            let mut work = TrialWork {
                left: usize::MAX,
                bytes: ReadBudget::standard(),
                control: None,
                protected: IdSet::new(),
                reported: BTreeMap::new(),
            };
            let (mut result, calculation) =
                current.comparison(request, &sealed, keys, (policy, None), rule, &mut work)?;
            result
                .fields
                .insert("calculation".into(), serde_json::to_value(calculation)?);
            current.deposit_derived(&result, &mut work.bytes, Some(&sealed))
        })
    }
}

/// A standalone comparison has its own registered work budget. A comparison
/// within a research chain also shares all outer scan and read allowances.
pub(crate) struct TrialWork {
    pub left: usize,
    pub bytes: ReadBudget,
    control: Option<ReadBudget>,
    pub protected: IdSet,
    pub reported: BTreeMap<String, (usize, Costs)>,
}

impl TrialWork {
    pub(crate) fn bounded(left: usize, bytes: &ReadBudget) -> Self {
        Self {
            left,
            bytes: bytes.shared_allowance(),
            control: Some(bytes.shared_allowance()),
            protected: IdSet::new(),
            reported: BTreeMap::new(),
        }
    }

    pub(crate) fn charge(&mut self, n: usize) -> Result<()> {
        self.left = self.left.checked_sub(n).context(Problem::Budget)?;
        Ok(())
    }

    fn read(&mut self, view: &InventoryReader<'_>, id: Id) -> Result<Document> {
        self.charge(1)?;
        match &mut self.control {
            Some(bytes) => view.read_bounded(id, bytes),
            None => view.read(id),
        }
    }

    fn walk(&mut self, view: &InventoryReader<'_>, roots: &[Id]) -> Result<crate::store::Closure> {
        let Some(bytes) = &mut self.control else {
            return Ok(view.evidence_walk(roots, view.member_count()));
        };
        let walk = view.walk_sources(
            roots,
            self.left,
            crate::store::AccessUse::Purpose("read"),
            Some(bytes),
            |_| false,
            |_, _, _| Ok(()),
        )?;
        self.charge(walk.visited.len())?;
        ensure!(
            !walk
                .frontier
                .values()
                .any(|g| g.contains(&crate::store::DependencyGap::StepBudget)),
            Problem::Budget
        );
        Ok(walk)
    }
}

impl InventoryReader<'_> {
    /// Check the exact same registration, witness, comparison and selection
    /// for deposition and for a replay inside a decision.
    pub(crate) fn comparison(
        &self,
        request: &Comparison,
        sealed: &Snapshot,
        keys: &BTreeSet<PublicKey>,
        (policy, grants): (Id, Option<science::Policies<'_>>),
        rule: ComparisonRule,
        work: &mut TrialWork,
    ) -> Result<(Document, science::Calculation)> {
        use TrialRejection::*;
        let (profile, witness) = rule.profile();
        ensure!(
            sealed.objects.contains(&request.plan)
                && !sealed.objects.contains(&request.observation)
                && !sealed.objects.contains(&request.signature),
            InvalidPrecommitment
        );
        let before = InventoryReader::materialized(self.archive, sealed);
        let plan = work
            .read(&before, request.plan)
            .context(InvalidPrecommitment)?;
        // An investigation binds every declared premise of its plan. A
        // later report cannot supply missing instructions retroactively.
        if work.control.is_some() {
            ensure!(
                work.walk(&before, &[request.plan])?.frontier.is_empty(),
                InvalidPrecommitment
            );
        }
        let report = work
            .read(self, request.observation)
            .context(TrialProtocolMismatch)?;
        ensure!(
            plan.kind == Kind::Plan
                && plan.text_field("rule") == Some(profile)
                && report.kind == Kind::Occurrence
                && report.unqualified("plan").ok().flatten() == Some(request.plan)
                && report.unqualified("sealed-head").ok().flatten() == Some(request.sealed_head)
                && report.same_context(&plan),
            TrialProtocolMismatch
        );
        let signer = work
            .read(self, request.signature)
            .context(UntrustedTrialController)?
            .attested_by(request.observation, &plan.scope, witness, Some(keys))
            .context(UntrustedTrialController)?;
        let registration = rule.registration(&plan, &report)?;
        let mut links = vec![
            link("plan", request.plan),
            link("assessment-evidence", request.observation),
            link("signature", request.signature),
            link("policy", policy),
        ];
        let mut fields = json!({"rule":profile});
        let (observations, mut observed) = if rule == ComparisonRule::DefinedStudy {
            let protected = plan.one("protected").context(InvalidTrialManifest)?;
            links.push(link("protected", protected));
            let manifest = work
                .read(&before, protected)
                .context(InvalidTrialManifest)?;
            let tasks = manifest.roles("task").collect::<Vec<_>>();
            let held = tasks.iter().copied().collect::<BTreeSet<_>>();
            ensure!(
                manifest.kind == Kind::Manifest && !held.is_empty() && held.len() == tasks.len(),
                InvalidTrialManifest
            );
            let (data, roles) = before.study(&plan, &report, signer, tasks, &held, work)?;
            work.charge(data.observations.len())?;
            let (tested, arms) = data.validate(&held, registration.budget, work)?;
            fields["registered"] = json!(data.tasks.len());
            fields["tested"] = json!(tested);
            fields["observations"] = json!(data.observations.len());
            fields["independent_roles"] = json!(roles);
            for key in ["use_range", "reassess_when"] {
                fields[key] = plan.fields[key].clone();
            }
            (Observations::Controlled(data), arms)
        } else {
            (Observations::Named(&report), BTreeMap::new())
        };
        links.extend(registration.programs().map(|(role, id)| link(role, id)));
        links.extend(plan.links(TRIGGER).cloned());
        links.extend(
            plan.links("strategy")
                .chain(plan.links("previous-step"))
                .cloned(),
        );
        let local;
        let grants = if let Some(policy) = grants {
            policy
        } else {
            local = self
                .read_bounded(policy, &mut work.bytes)
                .context(Problem::Unavailable(policy))?;
            science::Policies {
                receiver: &local,
                issuer: None,
            }
        };
        let (calculation, output) =
            registration.compare(&before, self, grants, &plan, observations, work)?;
        if let Some(value) = output {
            if value.is_boolean() || value.is_null() {
                fields["criterion_met"] = value;
            } else {
                let choice = Choice::deserialize(value).context(InvalidStudySelection)?;
                for label in choice.selected {
                    let id = observed
                        .remove(label.as_str())
                        .context(InvalidStudySelection)?;
                    links.push(qualified_link("selected", label, id));
                }
                fields["result"] = choice.result;
            }
        }
        let result = Document::new(Kind::Derivation, &plan.subject, &plan.scope, fields, links)?;
        Ok((result, calculation))
    }

    fn study<'a>(
        &self,
        plan: &'a Document,
        report: &'a Document,
        signer: PublicKey,
        tasks: Vec<Id>,
        held: &IdSet,
        work: &mut TrialWork,
    ) -> Result<(Study<'a>, BTreeSet<String>)> {
        use TrialRejection::*;
        let mut arms = BTreeMap::new();
        let mut profiles = BTreeSet::new();
        for edge in plan.links("arm") {
            ensure!(
                arms.insert(edge.qualifier.as_str(), edge.target).is_none()
                    && profiles.insert(edge.target),
                TrialProtocolMismatch
            );
        }
        ensure!((1..=MAX_ITEMS).contains(&arms.len()), Problem::Limit);
        let roles = self.check_trial_independence(plan, signer, &arms, held, work)?;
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
        let limits: BTreeMap<&str, Costs> = plan.field("limits").context(TrialBudgetMismatch)?;
        let labels = plan
            .optional_field::<Vec<&str>>("schedule")
            .context(TrialPairingMismatch)?;
        let observations = report
            .fields
            .get("observations")
            .and_then(Value::as_array)
            .context(IncompleteStudy)?;
        let design = plan.fields.get("design").context(TrialProtocolMismatch)?;
        ensure!(
            arms.keys().eq(limits.keys())
                && limits
                    .values()
                    .all(|m| !m.is_empty() && m.keys().all(|k| name(k))),
            TrialBudgetMismatch
        );
        // A schedule commits to one column per arm and exact resource use.
        // Check the signed rows and bind both programs against the same columns.
        let schedule = if let Some(labels) = labels {
            ensure!(labels.len() == arms.len(), TrialPairingMismatch);
            let columns: BTreeMap<_, _> = labels.into_iter().zip(0..).collect();
            ensure!(columns.keys().eq(arms.keys()), TrialPairingMismatch);
            Some(columns)
        } else {
            None
        };
        Ok((
            Study {
                design,
                arms,
                limits,
                tasks,
                observations,
                schedule,
            },
            roles,
        ))
    }

    fn responsible(&self, item: &Document, work: &mut TrialWork) -> Result<PublicKey> {
        let id = item.one("responsible")?;
        let bytes = match &mut work.control {
            Some(bytes) => self.resolve_bounded(id, bytes)?,
            None => self.resolve(id)?.0,
        };
        PublicKey::canonical(std::str::from_utf8(&bytes)?)
    }

    fn check_trial_independence(
        &self,
        plan: &Document,
        signer: PublicKey,
        arms: &BTreeMap<&str, Id>,
        held: &IdSet,
        work: &mut TrialWork,
    ) -> Result<BTreeSet<String>> {
        use TrialRejection::*;
        let mut roots: Vec<_> = arms.values().copied().collect();
        for &id in &roots {
            let item = work.read(self, id).context(TrialProtocolMismatch)?;
            ensure!(
                item.kind == Kind::Profile && item.scope == science::SCOPE,
                TrialProtocolMismatch
            );
            let owner = self
                .responsible(&item, work)
                .context(TrialControlNotIndependent)?;
            ensure!(owner != signer, TrialControlNotIndependent);
        }
        let roles = plan
            .field::<unique_json::UniqueSet<String>>("independent_roles")
            .context(TrialProtocolMismatch)?
            .0;
        ensure!(
            !roles.is_empty() && roles.iter().all(|role| !role.trim().is_empty()),
            Error::new(TrialProtocolMismatch).context("missing independence roles")
        );
        roots.extend(plan.roles(TRIGGER));
        if work.control.is_some() {
            for role in ["comparison", "criterion", "study-check"] {
                roots.extend(plan.roles(role));
            }
        }
        roots.extend(plan.roles("strategy"));
        let methods = work.walk(self, &roots)?;
        ensure!(
            methods.frontier.is_empty(),
            Error::new(TrialProtocolMismatch)
                .context("unknown method dependencies at precommitment")
        );
        for &task in held {
            work.protected.insert(task);
            ensure!(
                !methods.visited.contains(&task),
                Error::new(ProtectedTaskExposure).context("protected task in method dependencies")
            );
            let evidence = work.walk(self, &[task])?;
            ensure!(
                evidence.frontier.is_empty(),
                Error::new(InvalidTrialManifest).context("unknown protected task lineage")
            );
            let mut found = BTreeSet::new();
            for id in evidence.visited.into_iter().filter(|id| id.is_record()) {
                let item = work.read(self, id).context(InvalidTrialManifest)?;
                for edge in item.inputs.into_iter().filter(|e| roles.contains(&e.role)) {
                    ensure!(
                        !methods.visited.contains(&edge.target),
                        Error::new(ProtectedTaskExposure).context(format!(
                            "shared method and protected {} evidence: {}",
                            edge.role, edge.target
                        ))
                    );
                    work.protected.insert(edge.target);
                    found.insert(edge.role);
                }
            }
            ensure!(
                roles.is_subset(&found),
                Error::new(InvalidTrialManifest)
                    .context("protected task lacks a declared independence role")
            );
        }
        Ok(roles)
    }
}
