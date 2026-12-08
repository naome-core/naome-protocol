use crate::{
    executor::{Dispatch, Request},
    payload::PayloadCheckOutcome,
    profile::{Document, Kind, PUBLIC, PublicKey, RESEARCH_POLICY, allows, attest, link},
    store::{Archive, ByteBudget, InventoryReader, ObjectAvailability, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use ethnum::I256;
use rusqlite::{Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{cmp::Ordering, collections::BTreeSet, fmt::Display, num::NonZeroU128, str::FromStr};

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
fn decimal<T: Display, S: serde::Serializer>(value: &T, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

/// Exact rational scores. JSON encodes each integer as a signed decimal string.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ValueOfInformation {
    #[serde(serialize_with = "decimal")]
    pub prior_loss_numerator: i128,
    #[serde(serialize_with = "decimal")]
    pub posterior_loss_numerator: i128,
    #[serde(serialize_with = "decimal")]
    pub net_gain_numerator: i128,
    #[serde(serialize_with = "decimal")]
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
        let mut prior = vec![0i128; worlds];
        // A signed 64-bit loss weighted by at most i128::MAX total mass fits in
        // 256 bits, including partial sums before opposite-signed terms cancel.
        let min_loss = |mass: &[i128]| -> Result<I256> {
            self.losses
                .iter()
                .map(|decision| {
                    decision
                        .iter()
                        .zip(mass)
                        .map(|(&loss, &weight)| I256::from(loss) * I256::from(weight))
                        .sum()
                })
                .min()
                .context("no feasible decision")
        };
        let mut posterior = I256::ZERO;
        for row in &self.joint_masses {
            let mass: Vec<_> = row.iter().copied().map(i128::from).collect();
            for (p, w) in prior.iter_mut().zip(&mass) {
                *p = p.checked_add(*w).context("mass overflow")?;
            }
            posterior += min_loss(&mass)?;
        }
        let total = prior
            .iter()
            .try_fold(0i128, |s, w| s.checked_add(*w))
            .context("mass overflow")?;
        ensure!(total > 0, "zero probability mass");
        let before = min_loss(&prior)?;
        let net = before - posterior - I256::from(total) * I256::from(self.acquisition_cost);
        let score = |factor: i128| -> Result<ValueOfInformation> {
            let divisor = I256::from(factor);
            Ok(ValueOfInformation {
                prior_loss_numerator: (before / divisor)
                    .try_into()
                    .context("prior loss overflow")?,
                posterior_loss_numerator: (posterior / divisor)
                    .try_into()
                    .context("posterior loss overflow")?,
                net_gain_numerator: (net / divisor).try_into().context("net benefit overflow")?,
                denominator: total / factor,
            })
        };
        let value = score(1).or_else(|_| {
            // Keep the existing score representation when scaling the input weights suffices.
            let weights = self
                .joint_masses
                .iter()
                .flatten()
                .copied()
                .map(i128::from)
                .fold(0, gcd);
            if weights > 1
                && let Ok(value) = score(weights)
            {
                return Ok(value);
            }
            // Splitting an outcome can leave coprime weights even when the expected
            // losses share a denominator. An integer acquisition cost also preserves this factor.
            let factor = [before, posterior].into_iter().fold(total, |factor, loss| {
                gcd(factor, (loss % I256::from(factor)).as_i128().abs())
            });
            score(factor)
        })?;
        Ok((value, prior))
    }
}

fn gcd(mut a: i128, mut b: i128) -> i128 {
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
        authority_keys: &BTreeSet<PublicKey>,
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
            let crate::store::BlobDeposit {
                id: access,
                availability,
            } = archive.blob(&grant, Id::blob(PUBLIC))?;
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
                    let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
                    let closure =
                        self.close_payload_check(&tx, r, &decision, plan_id, target, id)?;
                    tx.commit()?;
                    Some(closure)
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
        let (outcome, detail) = match checked {
            Ok(n) => (PayloadCheckOutcome::Verified, format!("verified {n} bytes")),
            Err(error) => (
                error
                    .downcast_ref()
                    .copied()
                    // The sink cannot fail. An unclassified error here is a record decoding error.
                    .unwrap_or(PayloadCheckOutcome::InvalidDescriptor),
                format!("{error:#}"),
            ),
        };
        let report = Document::new(
            Kind::Occurrence,
            &r.subject,
            &decision.scope,
            json!({
                "attempt": r.attempt,
                "execution": "observed",
                "operation": r.operation,
                "passed": outcome == PayloadCheckOutcome::Verified,
                "payload_outcome": outcome,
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
        let trusted = [PublicKey::from(witness.verifying_key())].into();
        self.reconcile_attempt(&head, &r.attempt, id, signature, &trusted)?;
        let closure = self.close_payload_check(&tx, r, &decision, plan_id, target, id)?;
        tx.commit()?;
        Ok(Execution {
            state: "observed".into(),
            occurrence: Some(id),
            closure: Some(closure),
        })
    }
    fn close_payload_check(
        &self,
        tx: &Transaction<'_>,
        r: &Request,
        decision: &Document,
        plan: Id,
        descriptor: Id,
        id: Id,
    ) -> Result<Id> {
        let saved: Option<String> = tx.query_row(
            "SELECT closure FROM attempts WHERE id=? AND witness=?",
            params![r.attempt, id.to_string()],
            |row| row.get(0),
        )?;
        let check_readback = |readback: Document| -> Result<bool> {
            ensure!(readback.scope == decision.scope, "wrong readback scope");
            readback.check_reported_action(&r.operation, || Ok(descriptor))?;
            readback
                .payload_check_result(&readback.field::<String>("execution")?)?
                .context("closure requires an observed payload check")
        };
        if let Some(closure) = saved {
            // Revalidate the recorded witness without sealing a new head on a retry.
            check_readback(self.read_with(id, |key| self.resolve_local(key))?)?;
            return closure.parse();
        }
        let head = self.snapshot("local-readback", BTreeSet::new())?;
        let result = if check_readback(self.read(&head, id, "read")?)? {
            "success"
        } else {
            "inconclusive"
        };
        let closure = InventoryReader::materialized(self, &head).deposit_derived(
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
        )?;
        tx.execute(
            "UPDATE attempts SET closure=? WHERE id=?",
            params![closure.to_string(), r.attempt],
        )?;
        Ok(closure)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub question: Id,
    pub proposals: BTreeSet<Id>,
    #[serde(deserialize_with = "crate::profile::unique_json::named")]
    pub ceilings: std::collections::BTreeMap<String, u64>,
    pub objective: String,
    pub loss_unit: String,
}
/// One decision per proposal edge in its canonical order.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProposalOutcome {
    Scored {
        #[serde(serialize_with = "decimal", deserialize_with = "read_decimal")]
        gain_numerator: i128,
        #[serde(serialize_with = "decimal", deserialize_with = "read_decimal")]
        denominator: NonZeroU128,
    },
    Ineligible {
        reason: ProposalRejection,
    },
}

fn read_decimal<'de, T, D>(d: D) -> Result<T, D::Error>
where
    T: FromStr + Display,
    T::Err: Display,
    D: serde::Deserializer<'de>,
{
    let literal = String::deserialize(d)?;
    let value: T = literal.parse().map_err(serde::de::Error::custom)?;
    if value.to_string() != literal {
        return Err(serde::de::Error::custom("noncanonical decimal integer"));
    }
    Ok(value)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalRejection {
    InvalidProposal,
    OutsideQuestion,
    ObjectiveMismatch,
    UnsupportedAction,
    ResourceCeiling,
    LossUnitMismatch,
    DecisionProblemMismatch,
    PriorMismatch,
    InvalidObservationModel,
}

/// A selection request names a different decision problem from the registered question.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionRequestMismatch {
    Objective,
    LossUnit,
}

impl std::fmt::Display for SelectionRequestMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Objective => "requested objective differs from the registered question",
            Self::LossUnit => "requested loss unit differs from the registered question",
        })
    }
}

impl std::error::Error for SelectionRequestMismatch {}

/// Evidence whose access could not be established for a selection at the requested snapshot.
#[derive(Debug)]
pub struct SelectionInputsUnavailable {
    pub inputs: BTreeSet<Id>,
}

impl std::fmt::Display for SelectionInputsUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("selection inputs unavailable at the requested snapshot")
    }
}

impl std::error::Error for SelectionInputsUnavailable {}

impl Archive {
    /// Rank observational plans for one decision problem. Execution independently rechecks authority.
    pub fn select(&self, s: &Snapshot, request: &Selection) -> Result<Id> {
        self.select_in(InventoryReader::materialized(self, s), request)
    }

    /// Rank proposals at a pinned head using authenticated paths to the inputs.
    pub fn select_at(&self, head: Id, request: &Selection) -> Result<Id> {
        self.select_in(self.inventory_reader(head)?, request)
    }

    fn select_in(&self, inventory: InventoryReader<'_>, request: &Selection) -> Result<Id> {
        let tx = self
            .db
            .is_autocommit()
            .then(|| Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate))
            .transpose()?;
        let question = self.read_with(request.question, |id| {
            inventory
                .resolve(id)
                .map(|(bytes, _)| bytes)
                .with_context(|| SelectionInputsUnavailable {
                    inputs: [id].into(),
                })
        })?;
        ensure!(
            question.kind == Kind::Question && !request.proposals.is_empty(),
            "need a question and proposed plans"
        );
        let losses: Vec<Vec<i64>> = question.field("losses")?;
        let registered_unit = question.field::<String>("loss_unit")?;
        let registered_objective = question.field::<String>("objective")?;
        ensure!(
            registered_objective == request.objective,
            SelectionRequestMismatch::Objective
        );
        ensure!(
            registered_unit == request.loss_unit,
            SelectionRequestMismatch::LossUnit
        );
        let prior: Vec<u64> = question.field("prior_masses")?;
        let prior_total: i128 = prior.iter().copied().map(i128::from).sum();
        ensure!(prior_total > 0, "no prior mass");
        let mut best = None;
        let mut outcomes = Vec::with_capacity(request.proposals.len());
        let mut links = vec![link("question", request.question)];
        for &id in &request.proposals {
            links.push(link("proposal", id));
            let evaluation = (|| -> Result<ValueOfInformation, ProposalRejection> {
                use ProposalRejection::*;
                let plan = inventory.read(id).map_err(|_| InvalidProposal)?;
                if plan.kind != Kind::Plan
                    || plan.one("question").ok() != Some(request.question)
                    || plan.subject != question.subject
                    || plan.scope != question.scope
                {
                    return Err(OutsideQuestion);
                }
                if plan.fields.get("objective").and_then(|v| v.as_str())
                    != Some(&registered_objective)
                {
                    return Err(ObjectiveMismatch);
                }
                if plan.fields.get("action_type").and_then(|v| v.as_str()) != Some("observation") {
                    return Err(UnsupportedAction);
                }
                let costs: std::collections::BTreeMap<String, u64> =
                    plan.field("costs").map_err(|_| InvalidProposal)?;
                if !costs
                    .iter()
                    .all(|(unit, cost)| request.ceilings.get(unit).is_some_and(|cap| cost <= cap))
                {
                    return Err(ResourceCeiling);
                }
                let model: ObservationModel = plan
                    .field("observation_model")
                    .map_err(|_| InvalidObservationModel)?;
                if model.loss_unit != registered_unit {
                    return Err(LossUnitMismatch);
                }
                if model.losses != losses {
                    return Err(DecisionProblemMismatch);
                }
                let (value, marginal) = model
                    .evaluate_with_marginal()
                    .map_err(|_| InvalidObservationModel)?;
                let marginal_total = marginal.iter().sum();
                if marginal.len() != prior.len()
                    || !marginal.iter().zip(&prior).all(|(&actual, &registered)| {
                        compare_ratios(
                            (actual, marginal_total),
                            (i128::from(registered), prior_total),
                        ) == Ordering::Equal
                    })
                {
                    return Err(PriorMismatch);
                }
                Ok(value)
            })();
            outcomes.push(match evaluation {
                Ok(v) => {
                    let gain = (v.net_gain_numerator, v.denominator);
                    if gain.0 > 0
                        && best.is_none_or(|(_, previous)| compare_ratios(gain, previous).is_gt())
                    {
                        best = Some((id, gain));
                    }
                    ProposalOutcome::Scored {
                        gain_numerator: v.net_gain_numerator,
                        denominator: u128::try_from(v.denominator)?.try_into()?,
                    }
                }
                Err(reason) => ProposalOutcome::Ineligible { reason },
            });
        }
        if let Some((id, _)) = best {
            links.push(link("selected", id));
        }
        let head = inventory.deposit_manifest()?;
        links.push(link("snapshot", head));
        let id = inventory.deposit_derived(
            &Document::new(
                Kind::Selection,
                &question.subject,
                &question.scope,
                json!({
                    "objective": request.objective,
                    "criterion": "positive expected reduction in loss after acquisition cost",
                    "loss_unit": request.loss_unit,
                    "ceilings": request.ceilings,
                    "proposal_outcomes": outcomes,
                    "tie_rule": "ascending content identifier",
                    "status": if best.is_some(){"selected"}else{"abstained"},
                }),
                links,
            )?,
            &mut ByteBudget::new(crate::evaluation::default_byte_limit()),
            None,
        )?;
        if let Some(tx) = tx {
            tx.commit()?;
        }
        Ok(id)
    }
}
