//! Interpret the signed log under the programs committed before observation.
use super::{Calculation, Document, Engine, Inputs, Members, Problem::*, Type};
use crate::{
    comparison::TrialRejection::{IncompleteStudy, InvalidStudySelection},
    store::{InventoryReader, ReadBudget},
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value as Json;

pub(crate) fn compare_study(
    sealed: &InventoryReader<'_>,
    policy: &Document,
    plan: &Document,
    data: crate::comparison::Study<'_>,
    bytes: &mut ReadBudget,
) -> Result<(Calculation, Json)> {
    let budget = plan.field("comparison_budget").context(Invalid)?;
    let method = plan.one("comparison").context(Invalid)?;
    let check = plan.optional("study-check").context(Invalid)?;
    let criterion = plan.optional("criterion").context(Invalid)?;
    let mut roots = vec![method];
    roots.extend(check);
    roots.extend(criterion);
    let docs = super::load_inputs(sealed, &roots, budget, bytes)?;
    let mut engine = Engine::new(
        Inputs {
            docs: &docs,
            reader: None,
        },
        super::Grants::read(policy)?,
        plan,
        budget,
    );
    let entry = engine.definition(check.unwrap_or(method), 0)?;
    let program = entry.function()?;
    // Irregular studies supply the complete canonical log to both programs.
    // A regular schedule can instead bind a typed sequence per named arm.
    let params = &program.signature.parameters;
    let args = if let [(_, schema)] = params.as_slice()
        && engine.types[schema].accepts_document()
    {
        ensure!(check.is_some(), IncompleteStudy);
        vec![engine.json_input(*schema, data)?]
    } else {
        let order = data.schedule.context(IncompleteStudy)?;
        ensure!(order.len() == params.len(), Incompatible);
        let rows = data.observations;
        let mut args = Vec::new();
        for (arm, schema) in params {
            let index = order
                .iter()
                .position(|&label| label == arm)
                .context(Incompatible)?;
            let record = data.arms[arm.as_str()];
            let Type::Sequence(kind) = *engine.types[schema] else {
                bail!(Incompatible)
            };
            let values = rows
                .iter()
                .skip(index)
                .step_by(order.len())
                .map(|row| engine.reported(kind, &row["value"], 0))
                .collect::<Result<Vec<_>>>()?;
            args.push(engine.group_value(*schema, record, Members::Items(values.into())));
        }
        args
    };
    let metric = if let Some(check) = check {
        ensure!(engine.call(check, &args, 0)?.truth()?, IncompleteStudy);
        let definition = engine.definition(method, 0)?;
        let metric = definition.function()?;
        // A schedule names arms. The validator's parameter order cannot
        // determine which sequence the metric sees under a different name.
        let inputs = if matches!(args.first(), Some(super::Value::Group { .. })) {
            let mut arms = params
                .iter()
                .map(|(name, _)| name)
                .zip(args)
                .collect::<std::collections::BTreeMap<_, _>>();
            ensure!(
                arms.len() == metric.signature.parameters.len(),
                Incompatible
            );
            metric
                .signature
                .parameters
                .iter()
                .map(|(name, _)| arms.remove(name).context(Incompatible))
                .collect::<Result<Vec<_>>>()?
        } else {
            args
        };
        engine.run(metric, &inputs, 0, None)?
    } else {
        engine.run(program, &args, 0, None)?
    };
    let result = if let Some(rule) = criterion {
        ensure!(metric.kind().is_some() && metric.closed(), Incompatible);
        Json::Bool(
            engine
                .call(rule, std::slice::from_ref(&metric), 0)?
                .truth()?,
        )
    } else if metric.kind().is_none() {
        Json::Bool(metric.truth()?)
    } else {
        ensure!(check.is_some(), InvalidStudySelection);
        let choice = metric.json_output().context(InvalidStudySelection)?;
        ensure!(choice.is_object(), InvalidStudySelection);
        choice
    };
    Ok((engine.finish(metric)?, result))
}
