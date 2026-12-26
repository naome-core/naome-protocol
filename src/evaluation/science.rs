use crate::{
    evaluation::{ArgumentEvidence, Method, Receipt, Standing, Status},
    profile::{Document, Kind},
    science::{self, Problem},
    wire::Id,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

impl Document {
    /// Predicate names only select a built-in interpretation without a rule binding.
    pub(crate) fn builtin_predicate(&self) -> Option<&str> {
        if self.has_science_rule() {
            return None;
        }
        self.fields.get("predicate")?.as_str()
    }
}

impl super::EvaluationContext<'_, '_> {
    pub(super) fn defined_rule(
        &self,
        claim: &Document,
        argument: &Document,
        proof: &mut ArgumentEvidence,
        out: &mut Receipt,
    ) -> Result<Standing> {
        let calculation = science::evaluate(
            &self.inventory.documents,
            &self.policy,
            claim,
            argument,
            self.argument_budget,
        )?;
        let value = calculation.value.truth()?;
        let target = argument.one("claim")?;
        for &(record, source) in &calculation.sources {
            ensure!(
                source != target && source != self.policy_id,
                Problem::Invalid
            );
            proof.cite(record, source);
        }
        out.check(
            science::METHOD,
            Status::Pass,
            "evaluated the admitted rule on reported inputs",
            &[proof.argument, argument.one(science::RULE_ROLE)?],
        );
        out.branches.push(super::ReceiptBranch::Diagnostic(
            json!({"calculation":calculation}),
        ));
        Ok(if value {
            Standing::Supported
        } else {
            Standing::Refuted
        })
    }
}

impl Receipt {
    pub(super) fn warrant_error(
        &mut self,
        argument: Id,
        error: &anyhow::Error,
        reasons: &mut super::AssessmentCoverage,
    ) {
        let Some(problem) = error.downcast_ref::<Problem>() else {
            return self.unknown("argument warrant", &error.to_string(), &[argument]);
        };
        match problem {
            Problem::Budget => {
                reasons.step_budget.insert(argument);
            }
            Problem::Depth => {
                reasons.depth_limit.insert(argument);
            }
            _ => {}
        }
        self.open_named(problem.code(), problem.input().as_slice(), problem.code());
        self.check(
            "argument warrant",
            Status::Unknown,
            problem.code(),
            &[argument],
        );
    }
}

/// The predicate compares the signed endpoint difference to a strict threshold.
pub(super) struct RawChange {
    threshold: i64,
    unit: String,
}

impl RawChange {
    pub(super) fn from_claim(claim: &Document) -> Result<Self> {
        Ok(Self {
            threshold: claim.field("threshold")?,
            unit: claim.field("unit")?,
        })
    }

    pub(super) fn display_claim(document: &Document) -> Option<String> {
        if document.kind != Kind::Claim || document.builtin_predicate()? != "raw-change-above" {
            return None;
        }
        Some(Self::from_claim(document).map_or_else(
            |_| "Unrecognized recorded change proposition".into(),
            |change| change.statement(),
        ))
    }

    fn statement(&self) -> String {
        format!(
            "The final reading minus the initial reading exceeds {} {}.",
            self.threshold, self.unit
        )
    }

    /// A named rise can express the same comparison when the linked question names
    /// that quantity. A negative threshold would also permit a fall.
    pub(super) fn check_statement<'a>(
        &self,
        claim: &Document,
        read_question: impl FnOnce(Id) -> Result<&'a Document>,
    ) -> Result<()> {
        if !claim.fields.contains_key("statement") {
            return Ok(());
        }
        let statement: String = claim.field("statement")?;
        if statement == self.statement() {
            return Ok(());
        }
        let question = read_question(claim.one("question")?)?;
        let quantity = question
            .fields
            .get("title")
            .and_then(|value| value.as_str())
            .and_then(|title| {
                title
                    .strip_prefix("Did the ")?
                    .strip_suffix(" rise or fall?")
            });
        ensure!(
            question.subject == claim.subject
                && question.scope == claim.scope
                && self.threshold >= 0
                && quantity.is_some_and(|name| {
                    !name.is_empty()
                        && name.chars().all(char::is_alphabetic)
                        && statement
                            == format!(
                                "The {name} rose by more than {} {}.",
                                self.threshold, self.unit
                            )
                }),
            "claim statement differs from the recorded change proposition"
        );
        Ok(())
    }
}

fn format_micrometres(value: i128) -> String {
    let magnitude = value.unsigned_abs();
    let sign = if value < 0 { "-" } else { "" };
    format!("{sign}{}.{:03}", magnitude / 1000, magnitude % 1000)
}

/// A manuscript reachable from two submitted witnesses establishes shared textual descent.
fn source_independence<'a>(
    claim: &Document,
    argument: &Document,
    argument_id: Id,
    mut source: impl FnMut(Id, Id) -> Result<&'a Document>,
    out: &mut Receipt,
) -> Result<Standing> {
    let witnesses: BTreeSet<_> = argument.roles("transcription").collect();
    let mut owners: BTreeMap<_, _> = witnesses.iter().map(|&id| (id, id)).collect();
    let mut immediate = BTreeSet::new();
    let mut shared_immediate = false;
    let mut shared = None;
    for &witness in &witnesses {
        let doc = source(argument_id, witness)?;
        ensure!(
            doc.kind == Kind::Derivation
                && doc.subject == claim.subject
                && doc.scope == claim.scope,
            "wrong transcription scope"
        );
        let mut child = witness;
        let mut manuscript = doc;
        loop {
            let mut parents = manuscript.roles("manuscript");
            let Some(parent) = parents.next() else {
                if child == witness {
                    out.unknown("manuscript descent", "missing manuscript", &[child]);
                }
                break;
            };
            // Locators on one exemplar identify passages within the same source.
            if parents.any(|id| id != parent) {
                let reason = if child == witness {
                    "ambiguous manuscript"
                } else {
                    "earlier exemplar is ambiguous"
                };
                out.unknown("manuscript descent", reason, &[child]);
                break;
            }
            let exemplar = source(child, parent)?;
            if !matches!(exemplar.kind, Kind::Occurrence | Kind::Derivation) {
                out.unknown(
                    "manuscript descent",
                    "the exemplar reference does not identify a manuscript occurrence or derivation",
                    &[child, parent],
                );
                break;
            }
            if child == witness {
                shared_immediate |= !immediate.insert(parent);
            }
            if let Some(owner) = owners.get(&parent) {
                if *owner != witness {
                    shared.get_or_insert(parent);
                }
                break;
            }
            owners.insert(parent, witness);
            child = parent;
            manuscript = exemplar;
        }
    }
    ensure!(witnesses.len() >= 2, "need more witnesses");

    let mut branch =
        json!({"documents": witnesses.len(), "distinct_source_records": immediate.len()});
    if let Some(id) = shared {
        if !shared_immediate {
            // The immediate-source counts alone do not show this intersection.
            branch["shared_manuscript"] = json!(id);
        }
        out.branches.push(super::ReceiptBranch::Diagnostic(branch));
        Ok(Standing::Refuted)
    } else {
        out.branches.push(super::ReceiptBranch::Diagnostic(branch));
        out.open_named(
            "independent-custody",
            &[],
            "independent custody and acquisition unknown",
        );
        Ok(Standing::Unresolved)
    }
}

pub(super) fn display_sample_count(claim: &Document) -> Option<String> {
    if claim.kind != Kind::Claim || claim.builtin_predicate()? != "sample-reports" {
        return None;
    }
    Some(claim.field::<u64>("count").map_or_else(
        |_| "Unrecognized respondent count proposition".into(),
        |count| format!("The sample reports {count} distinct respondents."),
    ))
}

pub(super) fn evaluate<'a>(
    method: Method,
    c: &Document,
    a: &Document,
    finite_set: Option<super::finite_sets::Proposition>,
    mut read: impl FnMut(Id) -> Result<&'a Document>,
    out: &mut Receipt,
    proof: &mut ArgumentEvidence,
) -> Result<Standing> {
    let pred: String = c.field("predicate")?;
    let argument = proof.argument;
    let mut source = |record, id| -> Result<&'a Document> {
        let doc = read(id)?;
        proof.cite(record, id);
        Ok(doc)
    };
    let mut evidence = |role: &str, kind: Kind| -> Result<&'a Document> {
        let d = source(argument, a.one(role)?)?;
        ensure!(d.kind == kind, "wrong evidence kind");
        Ok(d)
    };
    let conclusion = match (method, pred.as_str()) {
        (Method::RecordedDifference, "raw-change-above") => {
            let change = RawChange::from_claim(c)?;
            let r = evidence("reading", Kind::Occurrence)?;
            ensure!(
                r.subject == c.subject
                    && r.scope == c.scope
                    && r.field::<String>("unit")? == change.unit,
                "reading outside scope"
            );
            let [before, after]: [i64; 2] = r.field("positions")?;
            let delta = i128::from(after) - i128::from(before);
            out.branches.push(super::ReceiptBranch::Diagnostic(
                json!({"raw_difference":delta.to_string()}),
            ));
            if delta > i128::from(change.threshold) {
                Standing::Supported
            } else {
                Standing::Refuted
            }
        }
        (Method::LeastZero, "least-element") => {
            let theorem = evidence("proof", Kind::Derivation)?;
            let conclusion = finite_set
                .context("missing finite-set proposition")?
                .check_proof(c, theorem)?;
            out.branches.push(super::ReceiptBranch::Diagnostic(
                json!({"conclusion": conclusion}),
            ));
            Standing::Supported
        }
        (Method::DomainInclusion, "covers-domain") => {
            let narrow = evidence("restricted", Kind::Claim)?;
            let conclusion = finite_set
                .context("missing finite-set proposition")?
                .check_domains(c, narrow)?;
            let witness: Vec<u64> = a.field("witness")?;
            ensure!(
                !witness.is_empty() && !witness.contains(&0),
                "invalid coverage counterexample"
            );
            out.branches.push(super::ReceiptBranch::Diagnostic(
                json!({"counterexample":witness,"conclusion":conclusion}),
            ));
            Standing::Refuted
        }
        (Method::SourceIndependence, "independent-witnesses") => {
            source_independence(c, a, argument, source, out)?
        }
        (Method::SampleDescription, "sample-reports")
        | (Method::SurveyIdentification, "population-effect") => {
            let mut units = BTreeSet::new();
            let mut rider_only = true;
            let responses: BTreeSet<_> = a.roles("response").collect();
            ensure!(!responses.is_empty(), "empty sample");
            let mut unidentified = Vec::new();
            for &id in &responses {
                let r = source(argument, id)?;
                ensure!(
                    r.kind == Kind::Occurrence
                        && r.scope == c.scope
                        && r.field::<String>("population")? == c.subject,
                    "wrong population or study"
                );
                rider_only &=
                    r.fields.get("sampling_frame").and_then(|v| v.as_str()) == Some("route-riders");
                match r.fields.get("respondent").and_then(|value| value.as_str()) {
                    Some(identity) if !identity.trim().is_empty() => {
                        units.insert(identity);
                    }
                    _ => unidentified.push(id),
                }
            }
            if unidentified.is_empty() {
                out.branches.push(super::ReceiptBranch::Diagnostic(
                    json!({"unique_reported_units":units.len()}),
                ));
            } else {
                out.unknown(
                    "respondent identity",
                    "respondent identity is unknown",
                    &unidentified,
                );
                out.branches.push(super::ReceiptBranch::Diagnostic(
                    json!({"response_records":responses.len(), "identified_units":units.len(),
                    "unidentified_responses":unidentified.len()}),
                ));
            }
            if pred == "sample-reports" {
                let count = c.field::<u64>("count")?;
                let known = units.len() as u64;
                let possible = known..=known + unidentified.len() as u64;
                if count < known
                    || (!possible.contains(&count) && c.roles("response").next().is_some())
                {
                    // Identified respondents establish a lower bound. Only a bound sample establishes an upper bound.
                    Standing::Refuted
                } else if unidentified.is_empty() {
                    ensure!(count == known, "claimed sample count disagrees");
                    Standing::Supported
                } else {
                    Standing::Unresolved
                }
            } else {
                if rider_only {
                    out.open_named("non-rider-coverage", &[], "missing non-rider coverage");
                } else {
                    out.open_named(
                        "population-coverage",
                        &[],
                        "population coverage not established",
                    );
                }
                if a.roles("comparison").next().is_none() {
                    out.open_named("causal-comparison", &[], "missing causal comparison");
                } else {
                    out.open_named(
                        "causal-identification",
                        &[],
                        "comparison requires a causal identification warrant",
                    );
                }
                Standing::Unresolved
            }
        }
        (Method::UnitGridMap, "exact-translation") => {
            let u = evidence("source-profile", Kind::Profile)?;
            let m = evidence("target-profile", Kind::Profile)?;
            ensure!(
                u.subject == m.subject
                    && u.scope == m.scope
                    && u.subject == c.subject
                    && c.scope == u.scope,
                "profile target or frame mismatch"
            );
            let uf: String = u.field("functional")?;
            let mf: String = m.field("functional")?;
            let ud: u64 = u.field("max_um")?;
            let md: u64 = m.field("max_um")?;
            ensure!(
                u.field::<String>("unit")? == "um"
                    && m.field::<String>("unit")? == "mm"
                    && u.field::<u64>("step_um")? == 1
                    && m.field::<u64>("step_um")? == 1,
                "unsupported grid"
            );
            let mut counter = None;
            let mut cases = vec![];
            for id in a.roles("trace") {
                let d = source(argument, id)?;
                ensure!(
                    d.kind == Kind::Occurrence && d.scope == c.scope && d.subject == c.subject,
                    "trace scope mismatch"
                );
                let trace: Vec<i64> = d.field("positions_um")?;
                let eval = |f: &str| -> Result<i128> {
                    let (end, start) = match f {
                        "endpoint-change" => trace
                            .last()
                            .zip(trace.first())
                            .context("invalid endpoint change")?,
                        "peak-to-peak" => trace
                            .iter()
                            .max()
                            .zip(trace.iter().min())
                            .context("invalid excursion")?,
                        _ => bail!("unrecognised quantity definition"),
                    };
                    Ok(i128::from(*end) - i128::from(*start))
                };
                let x = u64::try_from(eval(&uf)?).context("trace outside source domain")?;
                let y = eval(&mf)?;
                ensure!(x <= ud, "trace outside source domain");
                let within_target_grid = (0..=i128::from(md)).contains(&y);
                cases.push(json!({
                    "source_um": x,
                    "target_mm": format_micrometres(y),
                    "within_target_grid": within_target_grid,
                }));
                if i128::from(x) != y || (uf != mf && !within_target_grid) {
                    // Below i64::MIN the research profile needs a decimal string for an exact integer.
                    let target = if y < i128::from(i64::MIN) {
                        json!(y.to_string())
                    } else {
                        json!(y)
                    };
                    counter = Some(json!({"trace":trace,"source_um":x,"target_um":target}));
                }
            }
            out.branches.push(super::ReceiptBranch::Diagnostic(
                json!({"reference_cases":cases}),
            ));
            if counter.is_none()
                && md < ud
                && matches!(
                    (uf.as_str(), mf.as_str()),
                    ("endpoint-change", "peak-to-peak") | ("peak-to-peak", "endpoint-change")
                )
            {
                // Both definitions return the rise on an increasing two-position trace.
                // Shift its origin when the rise is larger than a signed position can hold.
                let rise = md + 1;
                let end = i128::from(rise).min(i128::from(i64::MAX));
                counter = Some(json!({
                    "basis": "declared-domain", "trace": [end - i128::from(rise), end],
                    "source_um": rise, "target_um": rise
                }));
            }
            if let Some(w) = counter {
                out.branches.push(super::ReceiptBranch::Diagnostic(
                    json!({"mapping":"counterexample","witness":w}),
                ));
                Standing::Refuted
            } else if !matches!(uf.as_str(), "endpoint-change" | "peak-to-peak") || mf != uf {
                out.open_named(
                    "definition-equivalence",
                    &[],
                    "definitions do not establish equivalence",
                );
                Standing::Unresolved
            } else if md < ud {
                out.branches.push(super::ReceiptBranch::Diagnostic(
                    json!({"mapping":"partial","domain_um":[0,md],"first_excluded_um":md+1}),
                ));
                Standing::Refuted
            } else {
                out.branches.push(super::ReceiptBranch::Diagnostic(json!({"mapping":"exact","domain_um":[0,ud],"inverse":"multiply millimetres by 1000 on the declared lattice"})));
                Standing::Supported
            }
        }
        _ => bail!("unknown predicate or scientific evaluator"),
    };
    out.checks.push(crate::evaluation::Check {
        test: proof.method.clone().context("missing method")?,
        status: if conclusion == Standing::Unresolved {
            Status::Unknown
        } else {
            Status::Pass
        },
        basis: "executed pinned research profile rule".into(),
        inputs: a.inputs.iter().map(|i| i.target).collect(),
    });
    Ok(conclusion)
}

#[cfg(test)]
mod tests {
    use super::format_micrometres;

    #[test]
    fn signed_millimetres_preserve_the_full_micrometre_range() {
        for (value, expected) in [
            (i64::MIN, "-9223372036854775.808"),
            (-1001, "-1.001"),
            (-1000, "-1.000"),
            (-999, "-0.999"),
            (-125, "-0.125"),
            (-1, "-0.001"),
            (0, "0.000"),
            (1, "0.001"),
            (1000, "1.000"),
            (i64::MAX, "9223372036854775.807"),
        ] {
            assert_eq!(format_micrometres(i128::from(value)), expected);
        }
    }
}
