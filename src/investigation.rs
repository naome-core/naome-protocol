use crate::{
    executor::{Dispatch, Request},
    profile::{Document, Kind, PUBLIC, RESEARCH_POLICY, allows, attest, link},
    store::{Archive, ByteBudget, InventoryReader, ObjectAvailability, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{cmp::Ordering, collections::BTreeSet};

/// Each outcome row contains joint integer masses for its outcome and the possible worlds.
/// All feasible decisions remain available after observation; losses share one unit.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationModel {
    pub losses: Vec<Vec<i64>>,
    pub joint_masses: Vec<Vec<u64>>,
    pub loss_unit: String,
    pub acquisition_cost: i64,
}
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ValueOfInformation {
    pub prior_loss_numerator: i128,
    pub posterior_loss_numerator: i128,
    pub net_gain_numerator: i128,
    pub denominator: i128,
}
impl ObservationModel {
    pub fn evaluate(&self) -> Result<ValueOfInformation> {
        Ok(self.evaluate_with_marginal()?.0)
    }

    fn evaluate_with_marginal(&self) -> Result<(ValueOfInformation, Vec<i128>)> {
        ensure!(
            !self.loss_unit.trim().is_empty()
                && self.acquisition_cost >= 0
                && !self.losses.is_empty()
                && !self.joint_masses.is_empty(),
            "incomplete decision problem"
        );
        let worlds = self.losses[0].len();
        ensure!(
            worlds > 0
                && self.losses.iter().all(|r| r.len() == worlds)
                && self.joint_masses.iter().all(|r| r.len() == worlds),
            "unaligned worlds"
        );
        let raw = self.evaluate_masses(worlds, 1);
        if raw.is_ok() {
            return raw;
        }
        // Preserve the original integer scores when they fit. Equivalent weights
        // may have a common factor large enough to overflow an intermediate loss.
        let mut divisor = 0;
        for &weight in self.joint_masses.iter().flatten() {
            divisor = gcd(divisor, weight);
            if divisor == 1 {
                return raw;
            }
        }
        if divisor == 0 {
            return raw;
        }
        self.evaluate_masses(worlds, divisor)
    }

    fn evaluate_masses(
        &self,
        worlds: usize,
        divisor: u64,
    ) -> Result<(ValueOfInformation, Vec<i128>)> {
        let mut prior = vec![0i128; worlds];
        let min_loss = |mass: &[i128]| -> Result<i128> {
            self.losses
                .iter()
                .map(|d| {
                    d.iter().zip(mass).try_fold(0i128, |sum, (v, w)| {
                        sum.checked_add(i128::from(*v).checked_mul(*w)?)
                    })
                })
                .collect::<Option<Vec<_>>>()
                .context("loss arithmetic overflow")?
                .into_iter()
                .min()
                .context("no feasible decision")
        };
        let mut posterior = 0i128;
        for row in &self.joint_masses {
            let mass: Vec<_> = row
                .iter()
                .map(|&weight| i128::from(weight / divisor))
                .collect();
            for (p, w) in prior.iter_mut().zip(&mass) {
                *p = p.checked_add(*w).context("mass overflow")?;
            }
            posterior = posterior
                .checked_add(min_loss(&mass)?)
                .context("expected loss overflow")?;
        }
        let total = prior
            .iter()
            .try_fold(0i128, |s, w| s.checked_add(*w))
            .context("mass overflow")?;
        ensure!(total > 0, "zero probability mass");
        let before = min_loss(&prior)?;
        let net = before
            .checked_sub(posterior)
            .and_then(|v| v.checked_sub(total.checked_mul(i128::from(self.acquisition_cost))?))
            .context("net benefit overflow")?;
        let value = ValueOfInformation {
            prior_loss_numerator: before,
            posterior_loss_numerator: posterior,
            net_gain_numerator: net,
            denominator: total,
        };
        Ok((value, prior))
    }
}

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// Compare nonnegative ratios with positive denominators without multiplying large masses.
fn compare_ratios(mut left: (i128, i128), mut right: (i128, i128)) -> Ordering {
    loop {
        let whole = (left.0 / left.1).cmp(&(right.0 / right.1));
        if whole != Ordering::Equal {
            return whole;
        }
        let left_rem = left.0 % left.1;
        let right_rem = right.0 % right.1;
        if left_rem == 0 || right_rem == 0 {
            return left_rem.cmp(&right_rem);
        }
        // Invert the fractional parts and swap sides to preserve the ordering.
        (left, right) = ((right.1, right_rem), (left.1, left_rem));
    }
}
#[derive(Serialize)]
pub struct Execution {
    pub state: String,
    pub occurrence: Option<Id>,
    pub closure: Option<Id>,
}
impl Archive {
    /// Built-in computational action. A facility can use the reservation and readback API for other operations.
    pub fn execute_payload_check(
        &mut self,
        s: &Snapshot,
        r: &Request,
        authority_keys: &BTreeSet<String>,
        witness: &ed25519_dalek::SigningKey,
        now: u64,
    ) -> Result<Execution> {
        ensure!(
            r.operation == "verify-payload",
            "unsupported local operation"
        );
        let decision = self.read(s, r.decision, "read")?;
        let plan_id = decision.one("plan")?;
        let plan = self.read(s, plan_id, "read")?;
        let target = plan.one("descriptor")?;
        ensure!(
            plan.kind == Kind::Plan
                && plan.scope == decision.scope
                && plan.subject == r.subject
                && plan.field::<u64>("planned_count")? == 1
                && plan.field::<String>("stopping")? == "one-payload"
                && plan.field::<String>("predicate")? == "exact-bytes",
            "incompatible execution plan"
        );
        let question = self.read(s, plan.one("question")?, "read")?;
        ensure!(
            question.kind == Kind::Question && question.subject == plan.subject,
            "plan question mismatch"
        );
        let limit = *r.costs.get("bytes").context("need byte reservation")?;
        let mut output_access = None;
        let dispatch = self.reserve_checked(s, r, authority_keys, now, |archive| {
            let grant = InventoryReader::materialized(archive, s).derived_access(
                &[r.decision, target],
                &mut ByteBudget::new(crate::evaluation::default_byte_limit()),
                None,
            )?;
            ensure!(
                allows(&grant, "read"),
                "execution evidence rights unavailable"
            );
            let (access, availability) = archive.store_blob(&grant, Id::blob(PUBLIC))?;
            ensure!(
                availability == ObjectAvailability::Available,
                "execution access descriptor unavailable"
            );
            output_access = Some(access);
            Ok(())
        })?;
        if let Dispatch::AlreadyRecorded { state, witness } = dispatch {
            let occurrence = witness.map(|x| x.parse()).transpose()?;
            let closure = match (state.as_str(), occurrence) {
                ("observed", Some(id)) => {
                    Some(self.close_payload_check(r, &decision, plan_id, id)?)
                }
                _ => None,
            };
            return Ok(Execution {
                state,
                occurrence,
                closure,
            });
        }
        let checked = self.materialize(s, target, "read", limit, std::io::sink());
        let (passed, detail) = match checked {
            Ok(n) => (true, format!("verified {n} bytes")),
            Err(e) => (false, e.to_string()),
        };
        let report = Document::new(
            Kind::Occurrence,
            &r.subject,
            &decision.scope,
            json!({
                "attempt": r.attempt,
                "execution": "observed",
                "operation": r.operation,
                "passed": passed,
                "detail": detail,
                "source": "local computation",
                "time": now,
            }),
            vec![link("decision", r.decision), link("descriptor", target)],
        )?;
        let tx = self.db.unchecked_transaction()?;
        let access = output_access.context("missing execution access descriptor")?;
        let id = self.document(&report, access)?;
        let signature = self.document(
            &attest(id, &decision.scope, "readback", RESEARCH_POLICY, witness)?,
            access,
        )?;
        let head = self.snapshot("local-executor", [s.id()?].into())?;
        let trusted = [hex::encode(witness.verifying_key().to_bytes())].into();
        self.reconcile_attempt(&head, &r.attempt, id, signature, &trusted)?;
        let closure = self.close_payload_check(r, &decision, plan_id, id)?;
        tx.commit()?;
        Ok(Execution {
            state: "observed".into(),
            occurrence: Some(id),
            closure: Some(closure),
        })
    }
    fn close_payload_check(
        &self,
        r: &Request,
        decision: &Document,
        plan: Id,
        id: Id,
    ) -> Result<Id> {
        let head = self.snapshot("local-readback", BTreeSet::new())?;
        let readback = self.read(&head, id, "read")?;
        ensure!(readback.scope == decision.scope, "wrong readback scope");
        // Older external readbacks could record observation without a checked outcome.
        let result = if readback
            .fields
            .get("passed")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            "success"
        } else {
            "inconclusive"
        };
        InventoryReader::materialized(self, &head).deposit_derived(
            &Document::new(
                Kind::Closure,
                &r.subject,
                &decision.scope,
                json!({
                    "attempt": r.attempt,
                    "result": result,
                    "planned_count": 1,
                    "completed_count": 1,
                    "reserved_costs": r.costs,
                    "exclusions": [],
                }),
                vec![
                    link("plan", plan),
                    link("decision", r.decision),
                    link("occurrence", id),
                ],
            )?,
            &mut ByteBudget::new(crate::evaluation::default_byte_limit()),
            None,
        )
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub question: Id,
    pub proposals: BTreeSet<Id>,
    pub ceilings: std::collections::BTreeMap<String, u64>,
    pub objective: String,
    pub loss_unit: String,
}
impl Archive {
    /// Rank observational plans for one decision problem. Execution independently rechecks authority.
    pub fn select(&self, s: &Snapshot, request: &Selection) -> Result<Id> {
        let question = self.read(s, request.question, "read")?;
        ensure!(
            question.kind == Kind::Question && !request.proposals.is_empty(),
            "need a question and proposed plans"
        );
        let losses: Vec<Vec<i64>> = question.field("losses")?;
        let registered_unit = question.fields.get("loss_unit");
        let registered_objective = question.fields.get("objective");
        let prior: Vec<u64> = question.field("prior_masses")?;
        let prior_total: i128 = prior.iter().copied().map(i128::from).sum();
        ensure!(prior_total > 0, "no prior mass");
        let mut best = None;
        let mut scores = vec![];
        let mut links = vec![link("question", request.question)];
        for &id in &request.proposals {
            links.push(link("proposal", id));
            let evaluation = (|| -> Result<ValueOfInformation> {
                let plan = self.read(s, id, "read")?;
                ensure!(
                    plan.kind == Kind::Plan
                        && plan.one("question")? == request.question
                        && plan.subject == question.subject
                        && plan.scope == question.scope,
                    "proposal outside question"
                );
                ensure!(
                    plan.field::<String>("objective")? == request.objective
                        && registered_objective.is_none_or(
                            |objective| objective.as_str() == Some(request.objective.as_str())
                        )
                        && plan.field::<String>("action_type")? == "observation",
                    "incompatible objective or action"
                );
                let costs: std::collections::BTreeMap<String, u64> = plan.field("costs")?;
                ensure!(
                    costs
                        .iter()
                        .all(|(u, n)| request.ceilings.get(u).is_some_and(|cap| n <= cap)),
                    "resource ceiling"
                );
                let model: ObservationModel = plan.field("observation_model")?;
                ensure!(
                    model.loss_unit == request.loss_unit,
                    "incommensurate acquisition cost"
                );
                // Earlier questions supplied their unit at selection time. A registered unit
                // is part of the loss matrix and cannot be overridden by the request.
                ensure!(
                    registered_unit.is_none_or(|unit| unit.as_str() == Some(&model.loss_unit)),
                    "loss unit differs from the registered question"
                );
                ensure!(model.losses == losses, "different decision problem");
                let (value, marginal) = model.evaluate_with_marginal()?;
                ensure!(marginal.len() == prior.len(), "different decision problem");
                ensure!(
                    marginal.iter().zip(&prior).all(|(&actual, &registered)| {
                        compare_ratios(
                            (actual, value.denominator),
                            (i128::from(registered), prior_total),
                        ) == Ordering::Equal
                    }),
                    "observation does not preserve registered prior probabilities"
                );
                Ok(value)
            })();
            match evaluation {
                Ok(v) => {
                    scores.push(json!({"gain_numerator":v.net_gain_numerator.to_string(),"denominator":v.denominator.to_string()}));
                    let gain = (v.net_gain_numerator, v.denominator);
                    if gain.0 > 0
                        && best.is_none_or(|(_, previous)| compare_ratios(gain, previous).is_gt())
                    {
                        best = Some((id, gain));
                    }
                }
                Err(e) => scores.push(json!({"open":e.to_string()})),
            }
        }
        if let Some((id, _)) = best {
            links.push(link("selected", id));
        }
        let head = self.deposit_manifest(s)?;
        links.push(link("snapshot", head));
        self.document(
            &Document::new(
                Kind::Selection,
                &question.subject,
                &question.scope,
                json!({
                    "objective": request.objective,
                    "criterion": "positive expected reduction in loss after acquisition cost",
                    "loss_unit": request.loss_unit,
                    "ceilings": request.ceilings,
                    "scores_in_proposal_order": scores,
                    "tie_rule": "ascending content identifier",
                    "status": if best.is_some(){"selected"}else{"abstained"},
                }),
                links,
            )?,
            Id::blob(PUBLIC),
        )
    }
}
