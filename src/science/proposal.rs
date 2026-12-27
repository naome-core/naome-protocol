use super::{Calculation, Document, Engine, Inputs, Problem::*, label};
use crate::investigation::ProposalRequest;
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::collections::BTreeMap;

type Costs = BTreeMap<String, u64>;

/// A generator sees the registered question fields and only the input values
/// bound by the caller. The archive supplies links, context and any pinned objective.
pub(crate) fn generate_plans<'a>(
    inputs: Inputs<'a>,
    policy: &Document,
    question: &'a Document,
    request: &ProposalRequest,
) -> Result<(Vec<serde_json::Value>, Calculation)> {
    let objective = question.fields.get("objective");
    ensure!(
        objective.is_none_or(|v| v.as_str().is_some_and(label)),
        Invalid
    );
    let mut engine = Engine::new(
        inputs,
        super::Grants::read(policy)?,
        question,
        request.budget,
    );
    let definition = engine.definition(request.generator, 0)?;
    let program = definition.function()?;
    let [(first, schema), params @ ..] = program.signature.parameters.as_slice() else {
        bail!(Incompatible)
    };
    ensure!(
        first == "question"
            && engine.types[schema].accepts_document()
            && engine.types[&program.signature.output.context(Incompatible)?].accepts_document(),
        Incompatible
    );
    ensure!(params.len() == request.inputs.len(), Invalid);
    let mut args = vec![engine.json_input(*schema, &question.fields)?];
    for (name, _) in params {
        args.push(engine.data(*request.inputs.get(name).context(Invalid)?, 0)?);
    }
    let value = engine.run(program, &args, 0, None)?;
    let bad = InvalidProposals(request.generator);
    let serde_json::Value::Array(mut plans) = value.json_output().context(bad)? else {
        bail!(bad)
    };
    ensure!(plans.len() <= request.limit, Limit);
    engine.spend(plans.len())?;
    for fields in &mut plans {
        let map = fields.as_object_mut().context(bad)?;
        // A mathematical conjecture or a reading protocol need not declare
        // an action or a resource unit. Validate these fields only when used.
        ensure!(!map.is_empty(), bad);
        for key in ["action_type", "objective"] {
            ensure!(
                map.get(key).is_none_or(|v| v.as_str().is_some_and(label)),
                bad
            );
        }
        if let Some(value) = map.get("costs") {
            let costs = Costs::deserialize(value).context(bad)?;
            ensure!(costs.keys().all(|s| label(s)), bad);
        }
        if let Some(pinned) = objective {
            ensure!(map.get("objective").is_none_or(|v| v == pinned), bad);
            map.insert("objective".into(), pinned.clone());
        }
    }
    Ok((plans, engine.finish(value)?))
}
