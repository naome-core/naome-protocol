//! Interpret the signed log under the programs committed before observation.
use super::{Calculation, Document, Engine, Problem::*, Value, check_record, check_type};
use crate::{
    comparison::{
        Observations, Registration,
        TrialRejection::{IncompleteStudy, InvalidStudySelection},
        TrialWork,
    },
    store::InventoryReader,
};
use anyhow::{Context, Result, ensure};
use serde_json::Value as Json;

impl Registration {
    /// Load all registered programs and their imports at the sealed cut. Only
    /// signed observations can supply later operands.
    pub(crate) fn compare(
        self,
        sealed: &InventoryReader<'_>,
        horizon: &InventoryReader<'_>,
        policies: super::Policies<'_>,
        plan: &Document,
        observations: Observations<'_>,
        work: &mut TrialWork,
    ) -> Result<(Calculation, Option<Json>)> {
        let triggers = plan.triggers()?;
        let roots: Vec<_> = self
            .programs()
            .map(|(_, id)| id)
            .chain(triggers.values().copied())
            .collect();
        let Registration {
            method,
            check,
            criterion,
            budget,
        } = self;
        let named = matches!(observations, Observations::Named(_));
        let inputs = if let Observations::Named(report) = observations {
            let inputs = super::Bindings::select(report, |role| role == "input")?.take("input");
            check_record(!inputs.is_empty())?;
            inputs
        } else {
            Default::default()
        };
        ensure!(budget <= crate::evaluation::MAX_EVALUATION_STEPS, Limit);
        let limit = budget.min(work.left);
        let mut remaining = limit;
        let bytes = &mut work.bytes;
        let mut docs = super::extend_inputs(sealed, &roots, &mut remaining, bytes)?;
        if named {
            let roots = inputs.values().copied().collect::<Vec<_>>();
            docs.extend(super::extend_inputs(
                horizon,
                &roots,
                &mut remaining,
                bytes,
            )?);
        }
        let mut reader = (horizon, bytes);
        let visited = limit - remaining;
        let mut engine = Engine::new(
            &docs,
            super::Grants::read(policies.receiver)?,
            plan,
            budget.min(work.left - visited),
        );
        if named {
            engine = engine.reading(&mut reader);
        }
        for &rule in triggers.values() {
            engine.function(rule, 0)?.signature.parameters_for(None)?;
        }
        let mut program = engine.function(check.unwrap_or(method), 0)?;
        // Irregular studies supply the complete canonical log to both programs.
        // A regular schedule can instead bind a typed sequence per named arm.
        let params = &program.signature.parameters;
        let mut args = match observations {
            Observations::Named(_) => engine.bind_arguments(&program, inputs, None, 0)?,
            Observations::Controlled(data)
                if let [(_, schema)] = params.as_slice()
                    && engine.types[schema].accepts_document() =>
            {
                ensure!(check.is_some(), IncompleteStudy);
                vec![engine.json_input(*schema, data)?]
            }
            Observations::Controlled(data) => {
                let order = data.schedule.context(IncompleteStudy)?;
                check_type(order.len() == params.len())?;
                let rows = data.observations;
                super::program::values(params, |arm, schema| {
                    let &index = order.get(arm).context(Incompatible)?;
                    let record = data.arms[arm];
                    let kind = engine.types[&schema].item()?;
                    let values = rows
                        .iter()
                        .skip(index)
                        .step_by(order.len())
                        .map(|row| engine.reported(kind, &row["value"], 0))
                        .collect::<Result<Vec<_>>>()?;
                    Ok(engine.group_value(schema, record, values))
                })?
            }
        };
        if check.is_some() {
            ensure!(!args.contains(&Value::Unknown), IncompleteStudy);
            let verdict = engine.invoke(&program, &args, 0)?;
            check_type(program.signature.output.is_none())?;
            ensure!(verdict == Value::Truth { value: true }, IncompleteStudy);
            let metric = engine.function(method, 0)?;
            // Only a canonical log is positional. Never let the validator's
            // order determine which named value the metric receives.
            if named || matches!(args.first(), Some(Value::Group { .. })) {
                let mut arms: std::collections::BTreeMap<_, _> = params
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .zip(args)
                    .collect();
                args = super::program::values(&metric.signature.parameters, |name, _| {
                    arms.remove(name).context(Incompatible)
                })?;
                check_type(arms.is_empty())?;
            }
            program = metric;
        }
        let metric = engine.run_bound(&program, &args, 0)?;
        check_type(!named || metric.closed() || metric == Value::Unknown)?;
        let result = if let Some(rule) = criterion {
            let kind = program.signature.output.context(Incompatible)?;
            let judge = engine.function(rule, 0)?;
            check_type(
                judge.signature.unary(None)? == kind
                    && (metric.closed() || named && metric == Value::Unknown),
            )?;
            let value = engine.run_bound(&judge, std::slice::from_ref(&metric), 0)?;
            Some(if named && value == Value::Unknown {
                Json::Null
            } else {
                Json::Bool(value.truth()?)
            })
        } else if named {
            None
        } else if metric.kind().is_none() {
            Some(Json::Bool(metric.truth()?))
        } else {
            ensure!(check.is_some(), InvalidStudySelection);
            let choice = metric.json_output().context(InvalidStudySelection)?;
            ensure!(choice.is_object(), InvalidStudySelection);
            Some(choice)
        };
        let issuer = policies.issuer.map(super::Grants::read).transpose()?;
        let (calculation, _) = engine.finish_issued(metric, issuer.as_deref())?;
        work.charge(visited + calculation.operations)?;
        Ok((calculation, result))
    }
}
