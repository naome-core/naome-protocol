//! Interpret the signed log under the programs committed before observation.
use super::{Calculation, Document, Engine, Inputs, Members, Problem::*};
use crate::{
    comparison::TrialRejection::{IncompleteStudy, InvalidStudySelection},
    store::{InventoryReader, ReadBudget},
};
use anyhow::{Context, Result, ensure};
use serde_json::Value as Json;

/// Load the registered program and all its imports at the sealed cut. Only
/// the named evidence operands may originate at the later observation cut.
pub(crate) fn compare_evidence(
    sealed: &InventoryReader<'_>,
    horizon: &InventoryReader<'_>,
    policy: &Document,
    plan: &Document,
    report: &Document,
    budget: usize,
    bytes: &mut ReadBudget,
) -> Result<Calculation> {
    let inputs = super::Bindings::select(report, |role| role == "input")?.take("input");
    ensure!(!inputs.is_empty(), Invalid);
    let method = plan.one("comparison")?;
    let mut remaining = budget;
    let mut docs = super::extend_inputs(sealed, &[method], &mut remaining, bytes)?;
    let roots = inputs.values().copied().collect::<Vec<_>>();
    docs.extend(super::extend_inputs(
        horizon,
        &roots,
        &mut remaining,
        bytes,
    )?);
    let mut reader = (horizon, bytes);
    let mut engine = Engine::new(
        Inputs {
            docs: &docs,
            reader: Some(&mut reader),
        },
        super::Grants::read(policy)?,
        plan,
        budget,
    );
    let program = engine.function(method, 0)?;
    ensure!(program.signature.predicate.is_none(), Incompatible);
    let result = engine.apply_bound(&program, inputs, None, 0)?;
    ensure!(
        result.closed() || result == super::Value::Unknown,
        Incompatible
    );
    engine.finish(result)
}

pub(crate) fn compare_study(
    sealed: &InventoryReader<'_>,
    policy: &Document,
    plan: &Document,
    data: crate::comparison::Study<'_>,
    bytes: &mut ReadBudget,
) -> Result<(Calculation, Json)> {
    let crate::comparison::Study {
        budget,
        comparison: method,
        check,
        criterion,
        ..
    } = data;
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
    let mut program = engine.function(check.unwrap_or(method), 0)?;
    // Irregular studies supply the complete canonical log to both programs.
    // A regular schedule can instead bind a typed sequence per named arm.
    let params = &program.signature.parameters;
    let mut args = if let [(_, schema)] = params.as_slice()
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
            let &index = order.get(arm.as_str()).context(Incompatible)?;
            let record = data.arms[arm.as_str()];
            let kind = engine.types[schema].item()?;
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
    if let Some(check) = check {
        let verdict = engine.call(check, &args, 0)?;
        ensure!(program.signature.output.is_none(), Incompatible);
        ensure!(
            verdict == super::Value::Truth { value: true },
            IncompleteStudy
        );
        let metric = engine.function(method, 0)?;
        // A schedule names arms. The validator's parameter order cannot
        // determine which sequence the metric sees under a different name.
        if matches!(args.first(), Some(super::Value::Group { .. })) {
            let mut arms = params
                .iter()
                .map(|(name, _)| name)
                .zip(args)
                .collect::<std::collections::BTreeMap<_, _>>();
            args = metric
                .signature
                .parameters
                .iter()
                .map(|(name, _)| arms.remove(name).context(Incompatible))
                .collect::<Result<Vec<_>>>()?;
            ensure!(arms.is_empty(), Incompatible);
        }
        program = metric;
    }
    let metric = engine.run(&program, &args, 0, None)?;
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
