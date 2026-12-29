use super::{Calculation, Document, Documents, Engine, Problem::*, label};
use crate::investigation::ProposalRequest;
use anyhow::{Context, Result, bail, ensure};

/// A generator sees the registered question fields and only the input values
/// bound by the caller. The archive supplies links, context and any pinned objective.
pub(crate) fn generate_plans<'a>(
    docs: &'a Documents,
    reader: &'a mut dyn super::source::SourceReader,
    policy: &Document,
    question: &'a Document,
    request: &ProposalRequest,
) -> Result<(Vec<serde_json::Value>, Calculation)> {
    let objective = question.fields.get("objective");
    let estimates = question
        .unqualified(crate::profile::INTEGER_ESTIMATES)
        .context(Invalid)?;
    if let Some(id) = estimates {
        ensure!(
            id == *crate::profile::PROFILE_ID
                && objective.is_none_or(|v| v.as_str().is_some_and(label)),
            Invalid
        );
    }
    let mut engine =
        Engine::new(docs, super::Grants::read(policy)?, question, request.budget).reading(reader);
    let program = engine.function(request.generator, 0)?;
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
    let value = engine.run(&program, &args, 0, None)?;
    let bad = InvalidProposals(request.generator);
    let serde_json::Value::Array(mut plans) = value.json_output().context(bad)? else {
        bail!(bad)
    };
    ensure!(plans.len() <= request.limit, Limit);
    engine.spend(plans.len())?;
    for fields in &mut plans {
        let map = fields.as_object_mut().context(bad)?;
        ensure!(!map.is_empty(), bad);
        if estimates.is_some() {
            for key in ["action_type", "objective"] {
                ensure!(
                    map.get(key).is_none_or(|v| v.as_str().is_some_and(label)),
                    bad
                );
            }
            if let Some(value) = map.get("costs") {
                ensure!(
                    value
                        .as_object()
                        .context(bad)?
                        .iter()
                        .all(|(k, v)| label(k) && v.is_u64()),
                    bad
                );
            }
        }
        if let Some(pinned) = objective {
            ensure!(map.get("objective").is_none_or(|v| v == pinned), bad);
            map.insert("objective".into(), pinned.clone());
        }
    }
    Ok((plans, engine.finish(value)?))
}
