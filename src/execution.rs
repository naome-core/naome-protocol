//! Check signed descriptions of procedures and observations, including after exchange.
//! The signatures attest claims about a run. They cannot establish physical execution.
use crate::{
    profile::{Document, Kind, PublicKey, RESEARCH_POLICY, verify_attestation},
    science::{self, Problem},
    store::{Archive, ReadBudget},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize)]
pub struct ReadbackAttestation {
    pub id: Id,
    pub signer: PublicKey,
    pub signature_valid: bool,
    /// None until the recipient supplies its trusted readback keys for this question.
    pub signer_trusted: Option<bool>,
}

impl ReadbackAttestation {
    pub(crate) fn verify(
        id: Id,
        document: &Document,
        target: Id,
        scope: &str,
        required_keys: Option<&BTreeSet<PublicKey>>,
    ) -> Result<Self> {
        let signer: PublicKey = document.subject.parse()?;
        let declared;
        let keys = match required_keys {
            Some(keys) => keys,
            None => {
                declared = BTreeSet::from([signer]);
                &declared
            }
        };
        verify_attestation(document, target, scope, "readback", RESEARCH_POLICY, keys)?;
        Ok(Self {
            id,
            signer,
            signature_valid: true,
            signer_trusted: required_keys.map(|_| true),
        })
    }
}

#[derive(thiserror::Error, Debug, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum Failure {
    #[error("invalid execution report")]
    InvalidExecutionProof,
    #[error("unverified procedure")]
    UnverifiedProcedure,
    #[error("untrusted observation signer")]
    UntrustedWorker,
    #[error("reported costs outside the study design")]
    ExecutionCostMismatch,
    #[error("report refers to a different plan")]
    ExecutionPlanMismatch,
}
use Failure::*;

type Costs = BTreeMap<String, u64>;
type Documents = BTreeMap<Id, Document>;

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ExecutionEvidence {
    pub plan: Id,
    pub procedure_signature: Id,
    pub program: Id,
    pub environment: Id,
    pub inputs: BTreeMap<String, Id>,
    pub parameters: serde_json::Value,
    pub worker: PublicKey,
    pub occurrence: Id,
    pub signature: Id,
    pub execution: String,
    pub time: u64,
    pub spent: Costs,
    pub output: Option<Id>,
    pub trace: Option<Id>,
}

impl ExecutionEvidence {
    pub(crate) fn artifacts(&self) -> impl Iterator<Item = Id> + '_ {
        [self.program, self.environment]
            .into_iter()
            .chain(self.inputs.values().copied())
    }
}

#[derive(Default)]
pub(crate) struct ExecutionTrust {
    plans: BTreeSet<Id>,
    investigators: BTreeSet<PublicKey>,
    workers: BTreeSet<PublicKey>,
}

impl ExecutionTrust {
    pub fn read(policy: &Document) -> Result<Self> {
        ensure!(
            policy.kind == Kind::Policy && policy.scope == RESEARCH_POLICY,
            Problem::Invalid
        );
        let mut trust = Self::default();
        for edge in policy
            .inputs
            .iter()
            .filter(|e| e.role == science::EXECUTION_ROLE)
        {
            ensure!(
                edge.target.is_record()
                    && edge.qualifier.is_empty()
                    && trust.plans.insert(edge.target),
                Problem::Invalid
            );
        }
        if !trust.plans.is_empty() {
            let mut keys: BTreeMap<String, BTreeSet<PublicKey>> = policy.field("keys")?;
            trust.investigators = keys.remove("procedure").unwrap_or_default();
            trust.workers = keys.remove("readback").unwrap_or_default();
        }
        Ok(trust)
    }

    pub fn check(&self, docs: &Documents, signature: Id) -> Result<ExecutionEvidence> {
        self.verify(docs, signature).map_err(|error| {
            if error.is::<Failure>() || error.is::<Problem>() {
                error
            } else {
                error.context(InvalidExecutionProof)
            }
        })
    }

    fn verify(&self, docs: &Documents, signature: Id) -> Result<ExecutionEvidence> {
        let read = |id| docs.get(&id).context(Problem::Unavailable(id));
        let signed = read(signature)?;
        let occurrence = signed.one("signed-original")?;
        let report = read(occurrence)?;
        let plan = report.one("plan")?;
        let procedure_signature = report.one("procedure-signature")?;
        let procedure = read(plan)?;
        let question = read(procedure.one("question")?)?;
        ensure!(
            self.plans.contains(&plan)
                && procedure.kind == Kind::Plan
                && question.kind == Kind::Question
                && question.same_context(procedure)
                && procedure.inputs.len() <= science::MAX_LINKS,
            UnverifiedProcedure
        );
        verify_attestation(
            read(procedure_signature)?,
            plan,
            &procedure.scope,
            "procedure",
            RESEARCH_POLICY,
            &self.investigators,
        )
        .context(UnverifiedProcedure)?;
        let worker: PublicKey = procedure.field("worker")?;
        let signer = ReadbackAttestation::verify(
            signature,
            signed,
            occurrence,
            &procedure.scope,
            Some(&self.workers),
        )
        .context(UntrustedWorker)?;
        ensure!(worker == signer.signer, UntrustedWorker);
        let program = procedure.one("program")?;
        let environment = procedure.one("environment")?;
        let mut inputs = BTreeMap::new();
        for edge in &procedure.inputs {
            match edge.role.as_str() {
                "input" => ensure!(
                    !edge.target.is_record()
                        && !edge.qualifier.trim().is_empty()
                        && inputs.insert(edge.qualifier.clone(), edge.target).is_none(),
                    UnverifiedProcedure
                ),
                "program" | "question" | "environment" if edge.qualifier.is_empty() => (),
                _ => return Err(UnverifiedProcedure.into()),
            }
        }
        let output = report.optional("outcome")?;
        let trace = report.optional("trace")?;
        let execution: String = report.field("execution")?;
        let time: u64 = report.field("time")?;
        let [start, end]: [u64; 2] = procedure.field("valid")?;
        ensure!(
            report.kind == Kind::Occurrence
                && report.same_context(procedure)
                && report.inputs.len()
                    == 2 + usize::from(output.is_some()) + usize::from(trace.is_some())
                && report.inputs.iter().all(|edge| edge.qualifier.is_empty())
                && report.fields.len() == 3
                && start <= time
                && time <= end
                && [program, environment]
                    .into_iter()
                    .chain(output)
                    .chain(trace)
                    .all(|id| !id.is_record())
                && if output.is_some() {
                    execution == "observed"
                } else {
                    trace.is_none() && execution == "not-executed"
                },
            InvalidExecutionProof
        );
        let spent: Costs = report.field("spent")?;
        let limits: Costs = procedure.field("limits")?;
        ensure!(
            spent.keys().eq(limits.keys())
                && spent.iter().all(|(unit, cost)| {
                    !unit.trim().is_empty()
                        && *cost <= limits[unit]
                        && (output.is_some() || *cost == 0)
                }),
            ExecutionCostMismatch
        );
        Ok(ExecutionEvidence {
            plan,
            procedure_signature,
            program,
            environment,
            inputs,
            parameters: procedure.raw_field("parameters")?.clone(),
            worker,
            occurrence,
            signature,
            execution,
            time,
            spent,
            output,
            trace,
        })
    }
}

impl Archive {
    /// Verify the signed observation and every cited artifact at the selected horizon.
    pub fn verify_execution(
        &self,
        head: Id,
        policy: Id,
        plan: Id,
        signature: Id,
    ) -> Result<ExecutionEvidence> {
        self.with_read_view(|| {
            let horizon = self.inventory_reader(head)?;
            let mut bytes = ReadBudget::new(crate::evaluation::default_byte_limit());
            let trust = ExecutionTrust::read(&horizon.read_bounded(policy, &mut bytes)?)?;
            let docs = science::load_inputs(
                &horizon,
                &[signature],
                crate::evaluation::MAX_EVALUATION_STEPS,
                &mut bytes,
            )?;
            let proof = trust.check(&docs, signature)?;
            ensure!(proof.plan == plan, ExecutionPlanMismatch);
            Ok(proof)
        })
    }
}
