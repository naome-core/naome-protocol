//! Keep conditional target values and omissions attached to the warrants that supplied them.
use super::{
    ArgumentEvidence, EvaluationContext, Method, Receipt, ReceiptBranch, Standing, WarrantBasis,
};
use crate::{
    profile::{Document, Kind},
    training_target::{AttestedTarget, EventStatus, TrainingTarget},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

/// Without a target on the claim, the proposition is that an outcome was reported.
/// A value-specific proposition uses the same typed representation as the observation.
pub(super) struct OutcomeClaim {
    target: Option<TrainingTarget>,
    reading_sources: BTreeMap<String, BTreeSet<Id>>,
}

impl OutcomeClaim {
    fn from_claim(claim: &Document) -> Result<Self> {
        let target = claim
            .fields
            .get("target")
            .map(|_| claim.field::<TrainingTarget>("target"))
            .transpose()?;
        Ok(Self {
            target,
            reading_sources: AttestedTarget::reading_sources(claim),
        })
    }

    fn statement(&self) -> String {
        self.target.as_ref().map_or_else(
            || "A source reports an outcome under the declared target profile.".into(),
            target_statement,
        )
    }

    pub(super) fn checked(claim: &Document) -> Result<Self> {
        let proposition = Self::from_claim(claim)?;
        if claim.fields.contains_key("statement") {
            ensure!(
                claim.field::<String>("statement")? == proposition.statement(),
                "claim statement differs from the typed outcome proposition"
            );
        }
        Ok(proposition)
    }

    pub(super) fn binds_target(&self) -> bool {
        self.target.is_some() || !self.reading_sources.is_empty()
    }

    pub(super) fn check_value(&self, attested: &AttestedTarget) -> Result<()> {
        ensure!(
            self.reading_sources
                .iter()
                .all(|(reading, sources)| attested.reading_sources.get(reading) == Some(sources)),
            "attested reading sources differ from the claimed editions"
        );
        let observed = &attested.value;
        if let Some(expected) = &self.target {
            ensure!(
                expected == observed || expected.clone().reduced() == observed.clone().reduced(),
                "attested outcome differs from the claimed target"
            );
        }
        Ok(())
    }
}

fn target_statement(target: &TrainingTarget) -> String {
    match target {
        TrainingTarget::TimeToEvent { time, unit, status } => {
            let observation = match status {
                EventStatus::Event => "Event observed",
                EventStatus::RightCensored => "Observation ended without an observed event",
            };
            format!("{observation} (time = {time}, unit = {unit}).")
        }
        _ => format!("Reported outcome {}", json!(target)),
    }
}

pub(super) fn display(document: &Document) -> Option<String> {
    match document.kind {
        Kind::Claim if document.fields.get("predicate")?.as_str()? == "training-target" => {
            Some(OutcomeClaim::from_claim(document).map_or_else(
                |_| "Unrecognized typed outcome proposition".into(),
                |claim| claim.statement(),
            ))
        }
        Kind::Occurrence if document.one("target-profile").is_ok() => document
            .field("target")
            .ok()
            .map(|value| target_statement(&value)),
        _ => None,
    }
}

type Values = BTreeSet<AttestedTarget>;
// None means a positive source omitted its value. An empty set is a qualitative warrant.
type Contribution = Option<Values>;

#[derive(Default)]
struct TargetCounts {
    missing: isize,
    values: BTreeMap<AttestedTarget, isize>,
}

impl TargetCounts {
    fn add(&mut self, contribution: &Contribution, delta: isize) {
        match contribution {
            None => self.missing += delta,
            Some(values) => {
                for target in values {
                    *self.values.entry(target.clone()).or_default() += delta;
                }
            }
        }
    }

    fn apply(&mut self, other: &Self, sign: isize) {
        self.missing += sign * other.missing;
        for (value, count) in &other.values {
            let entry = self.values.entry(value.clone()).or_default();
            *entry += sign * count;
            if *entry == 0 {
                self.values.remove(value);
            }
        }
    }

    fn contribution(&self) -> Contribution {
        (self.missing == 0).then(|| self.values.keys().cloned().collect())
    }
}

/// Store only cases that differ from the aggregate. Branch attribution is scanned
/// once, including when many qualitative alternatives share one numeric outcome.
#[derive(Default)]
struct TargetProjection {
    aggregate: Contribution,
    cases: BTreeMap<Id, Contribution>,
}

fn admits_target(standing: Option<Standing>) -> bool {
    matches!(standing, Some(Standing::Supported | Standing::Contested))
}

impl Receipt {
    fn target_projection(&self, selected: Option<Id>) -> Result<TargetProjection> {
        if self.argument_evidence.is_empty() {
            return Ok(TargetProjection::default());
        }
        let empty = Some(Values::new());
        let mut total = TargetCounts::default();
        let mut changes = BTreeMap::<Id, TargetCounts>::new();
        for arg in &self.argument_evidence {
            // Only an attributed review is known to contribute a judgement
            // without reporting a value. An opaque positive warrant can omit one.
            if arg.method.as_deref().map(Method::identify) == Some(Method::ReviewedWarrant) {
                continue;
            }
            let branches = self
                .branches
                .get(arg.branches.clone())
                .context("invalid argument branch range")?;
            let values: Values = branches
                .iter()
                .filter_map(|branch| match branch {
                    ReceiptBranch::Target { training_target } => Some(training_target.clone()),
                    _ => None,
                })
                .collect();
            let declared = (!values.is_empty()
                || (arg.basis == Some(WarrantBasis::Delegated) && arg.qualitative_only))
                .then_some(values);
            let ordinary = if admits_target(arg.result) {
                &declared
            } else {
                &empty
            };
            total.add(ordinary, 1);
            for branch in branches {
                let (id, case_targets) = match branch {
                    ReceiptBranch::Review { condition, .. } => (*condition, None),
                    ReceiptBranch::Delegated {
                        condition,
                        training_targets,
                        ..
                    } => (*condition, training_targets.as_ref()),
                    _ => continue,
                };
                if selected.is_some_and(|wanted| wanted != id) {
                    continue;
                }
                let warrant = arg.branch_warrant(branch)?;
                let scoped = match warrant {
                    case if !admits_target(Some(case.result)) => &empty,
                    _ if arg.basis == Some(WarrantBasis::Delegated)
                        && !arg.target_cases_checked =>
                    {
                        &None
                    }
                    _ => case_targets.unwrap_or(&declared),
                };
                if ordinary != scoped {
                    let change = changes.entry(id).or_default();
                    change.add(ordinary, -1);
                    change.add(scoped, 1);
                }
            }
        }
        let aggregate = total.contribution();
        let mut cases = BTreeMap::new();
        for (id, delta) in changes {
            total.apply(&delta, 1);
            let contribution = total.contribution();
            total.apply(&delta, -1);
            if contribution != aggregate {
                cases.insert(id, contribution);
            }
        }
        Ok(TargetProjection { aggregate, cases })
    }

    pub(crate) fn training_targets(&self, condition: Option<Id>) -> Result<Contribution> {
        let mut projection = self.target_projection(condition)?;
        let targets = condition
            .and_then(|id| projection.cases.remove(&id))
            .unwrap_or(projection.aggregate);
        if let Some(values) = &targets {
            ensure!(
                values.iter().all(AttestedTarget::fully_bound),
                "receipt lacks reading source attribution; reassess before using its target"
            );
        }
        Ok(targets)
    }
}

impl EvaluationContext<'_, '_> {
    /// Bind each projected value to the signed source occurrences before reusing it.
    fn witnessed_targets(
        &self,
        claim: &Document,
        proof: &ArgumentEvidence,
    ) -> Result<BTreeSet<AttestedTarget>> {
        let profile_id = claim.one("target-profile")?;
        let profile = self.doc(profile_id, Kind::Profile)?;
        let mut witnessed = BTreeSet::new();
        for citation in &proof.sources {
            let Some(outcome) = self.inventory.documents.get(&citation.source) else {
                continue;
            };
            if outcome.kind == Kind::Occurrence
                && outcome.subject == claim.subject
                && outcome.scope == claim.scope
                && super::correction::MeasurementUse::from_reading(outcome)
                    .matches_declared_coordinates(claim)
                && outcome.one("target-profile").ok() == Some(profile_id)
                && let Ok(target) = AttestedTarget::from_occurrence(profile, outcome)
            {
                witnessed.insert(target);
            }
        }
        Ok(witnessed)
    }

    pub(super) fn forward_scoped_evidence(
        &self,
        claim: &Document,
        typed: bool,
        transcript: &Receipt,
        original: Id,
        proof: &mut ArgumentEvidence,
        out: &mut Receipt,
    ) -> Result<()> {
        let cases = super::argument_evidence::DelegatedCases::project(
            transcript.result.context("missing delegated standing")?,
            Some(transcript),
        )?;
        let mut targets = TargetProjection::default();
        if typed {
            targets = transcript.target_projection(None)?;
            let witnessed = self.witnessed_targets(claim, proof)?;
            let proposition = OutcomeClaim::checked(claim)?;
            if claim.fields.contains_key("mode") || claim.fields.contains_key("event") {
                let has_value = |values: &Contribution| {
                    values.as_ref().is_some_and(|values| !values.is_empty())
                };
                ensure!(
                    (!admits_target(transcript.result) || has_value(&targets.aggregate))
                        && cases.cases.as_ref().is_none_or(|cases| {
                            cases.iter().all(|(id, case)| {
                                !admits_target(Some(case.result))
                                    || has_value(
                                        targets.cases.get(id).unwrap_or(&targets.aggregate),
                                    )
                            })
                        }),
                    "reassess the typed outcome with an attested event or mode"
                );
            }
            if proposition.binds_target() && admits_target(transcript.result) {
                ensure!(
                    targets.aggregate.is_some(),
                    "reassess the unbound value-specific outcome"
                );
            }
            for values in targets.cases.values().chain([&targets.aggregate]).flatten() {
                for target in values {
                    proposition.check_value(target)?;
                }
                ensure!(
                    values.is_subset(&witnessed),
                    "delegated training target lacks its profiled outcome"
                );
            }
            if let Some(values) = &targets.aggregate {
                proof.qualitative_only = values.is_empty();
                out.branches.extend(
                    values
                        .iter()
                        .cloned()
                        .map(|training_target| ReceiptBranch::Target { training_target }),
                );
            } else if transcript.result == Some(Standing::Supported) {
                out.unknown(
                    "delegated training target",
                    "reassess the signed receipt to recover its missing typed outcome",
                    &[original],
                );
            }
        }
        proof.unconditional_delegated_conflict = cases.unconditional_conflict;
        let Some(cases) = cases.cases else {
            proof.case_attribution_missing = true;
            return Ok(());
        };
        proof.target_cases_checked = typed && !cases.is_empty();
        for (condition, case) in cases {
            out.branches.push(ReceiptBranch::Delegated {
                condition,
                conditional_result: case.conditional_result,
                result: case.result,
                training_targets: targets.cases.remove(&condition),
            });
        }
        Ok(())
    }
}
