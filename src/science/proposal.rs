use super::{
    Calculation, Document, Documents, Engine, Problem::*, check_record, check_type, label,
};
use crate::{investigation::ProposalRequest, wire::Id};
use std::collections::{BTreeMap, BTreeSet};

/// Bind the union of named operands without giving a program access to
/// arguments absent from its signature. An operand may serve several rules.
pub(crate) struct RuleInputs<'a> {
    named: &'a BTreeMap<String, Id>,
    used: BTreeSet<&'a str>,
    pub(crate) reserve_document_context: bool,
    pub(crate) reported: Option<&'a super::IdSet>,
}

impl<'a> RuleInputs<'a> {
    pub(crate) fn bind<T>(
        named: &'a BTreeMap<String, Id>,
        run: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let mut inputs = Self {
            named,
            used: BTreeSet::new(),
            reserve_document_context: false,
            reported: None,
        };
        let result = run(&mut inputs)?;
        check_record(inputs.used.len() == named.len())?;
        Ok(result)
    }

    fn get(&mut self, name: &str) -> Option<Id> {
        let (key, &id) = self.named.get_key_value(name)?;
        self.used.insert(key);
        Some(id)
    }
}
use anyhow::{Context, Result, bail, ensure};

/// Run a recipient-admitted rule on named data. A document parameter named
/// "context" can also inspect the question and the available plans.
pub(crate) fn decision_rule(
    docs: &Documents,
    reader: &mut dyn super::source::SourceReader,
    policies: super::Policies<'_>,
    question: &Document,
    (rule, inputs): (Id, &mut RuleInputs<'_>),
    context: impl FnOnce() -> serde_json::Value,
    budget: usize,
) -> Result<Calculation> {
    let issuer = policies.issuer.map(super::Grants::read).transpose()?;
    let mut engine = Engine::new(
        docs,
        super::Grants::read(policies.receiver)?,
        question,
        budget,
    )
    .reading(reader);
    engine.reported = inputs.reported;
    let program = if question.kind == crate::profile::Kind::Derivation {
        ensure!(
            issuer.as_ref().is_none_or(|i| i.selectors.contains(&rule)),
            Unadmitted(rule)
        );
        engine.selector(rule)?
    } else {
        engine.function(rule, 0)?
    };
    if question.kind == crate::profile::Kind::Plan {
        let method = match (
            question.unqualified("method")?,
            question.unqualified("comparison")?,
        ) {
            (Some(id), None) | (None, Some(id)) => id,
            _ => bail!(Invalid),
        };
        engine.function(method, 0)?;
        program.signature.parameters_for(None)?;
    }
    let mut context = Some(context);
    let args = super::program::values(&program.signature.parameters, |name, ty| {
        let document = name == "context" && engine.types[&ty].accepts_document();
        if let Some(id) = inputs.get(name) {
            ensure!(!document || !inputs.reserve_document_context, Invalid);
            engine.parameter(id, ty, 1)
        } else {
            ensure!(document, crate::investigation::Pending);
            engine.json_input(ty, context.take().context(Invalid)?())
        }
    })?;
    let value = engine.run_bound(&program, &args, 0)?;
    check_type(value.closed() || value == super::Value::Unknown)?;
    Ok(engine.finish_issued(value, issuer.as_deref())?.0)
}

impl super::Value {
    pub(crate) fn choice(&self) -> Result<Option<String>> {
        match self {
            Self::Unknown => Ok(None),
            Self::Truth { value } => Ok(Some(value.to_string())),
            Self::Symbol { term, .. } => Ok(Some(term.clone())),
            _ => self
                .json_output()?
                .as_str()
                .map(|s| Some(s.to_owned()))
                .context(Incompatible),
        }
    }
}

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
        check_record(
            id == *crate::profile::PROFILE_ID
                && objective.is_none_or(|v| v.as_str().is_some_and(label)),
        )?;
    }
    let mut engine =
        Engine::new(docs, super::Grants::read(policy)?, question, request.budget).reading(reader);
    let program = engine.function(request.generator, 0)?;
    let [(first, schema), params @ ..] = program.signature.parameters.as_slice() else {
        bail!(Incompatible)
    };
    check_type(
        first == "question"
            && engine.types[schema].accepts_document()
            && engine.types[&program.signature.output.context(Incompatible)?].accepts_document(),
    )?;
    check_record(params.len() == request.inputs.len())?;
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
