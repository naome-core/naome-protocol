//! Ordered equations for agent-defined functions and proof checkers. Resolve
//! every case before selection, including imports in branches not taken.
use super::{
    Engine, Id,
    Problem::*,
    Value,
    definition::{Bindings, Type, label},
    program::{Code, Signature},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value as Json;
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Equations {
    parameters: Vec<String>,
    cases: Vec<Equation>,
}

crate::profile::unique_json::json_object! {
    #[derive(serde::Serialize)]
    #[serde(deny_unknown_fields)]
    struct Equation {
        when: Vec<Json>,
        #[serde(default = "always")]
        guard: Json,
        then: Json,
    }
}

fn always() -> Json {
    Json::Bool(true)
}

pub(super) struct Clause {
    when: Vec<Pattern>,
    guard: Expr,
    then: Expr,
}

enum Pattern {
    Ignore,
    Variable(usize),
    Constructor(String, Vec<Pattern>),
}

enum Expr {
    Variable(usize),
    Truth(bool),
    Construct(Id, String, Vec<Expr>),
    Assume(Id, std::rc::Rc<Value>),
    Call(Id, Vec<Expr>),
}

impl Equations {
    pub fn bind(
        self,
        id: Id,
        links: &mut Bindings<'_>,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<Type> {
        ensure!(
            (1..=engine.grants.limits.program_steps).contains(&self.cases.len()),
            Invalid
        );
        let signature = Signature::bind(self.parameters, links, engine, depth)?;
        let mut compiler = Compiler {
            id,
            signature: &signature,
            links,
            imports: BTreeMap::new(),
            variables: BTreeMap::new(),
        };
        let mut clauses = Vec::with_capacity(self.cases.len());
        for case in &self.cases {
            ensure!(case.when.len() == signature.parameters.len(), Invalid);
            compiler.variables.clear();
            let when = case
                .when
                .iter()
                .zip(&signature.parameters)
                .map(|(pattern, (_, kind))| compiler.pattern(engine, pattern, *kind, depth))
                .collect::<Result<_>>()?;
            let guard = compiler.expression(engine, &case.guard, None, depth)?;
            let then = compiler.expression(engine, &case.then, signature.output, depth)?;
            clauses.push(Clause { when, guard, then });
        }
        // An explicitly listed library can have entries absent from every case.
        // Validate their roles, declarations and signatures in stable name order.
        for role in ["assumption", "function"] {
            for (name, import) in links.take(role) {
                ensure!(label(name) && name != "self", Invalid);
                let bound = engine.inspect_import(import, depth)?;
                if role == "assumption" {
                    ensure!(matches!(bound, Type::Assumption(_)), Incompatible);
                } else {
                    bound.function()?;
                }
            }
        }
        Ok(signature.program(Code::Cases { id, clauses }))
    }
}

/// Each name is local to one definition. Pattern variables are local to one case.
struct Compiler<'a, 'doc> {
    id: Id,
    signature: &'a Signature,
    links: &'a mut Bindings<'doc>,
    imports: BTreeMap<(&'static str, &'a str), Id>,
    variables: BTreeMap<&'a str, (usize, Id)>,
}

impl<'a> Compiler<'a, '_> {
    fn import(&mut self, role: &'static str, name: &'a str) -> Result<Id> {
        ensure!(label(name) && name != "self", Invalid);
        let key = (role, name);
        if let Some(id) = self.imports.get(&key) {
            return Ok(*id);
        }
        let id = self.links.named(role, name)?;
        self.imports.insert(key, id);
        Ok(id)
    }

    fn pattern(
        &mut self,
        engine: &mut Engine<'_>,
        raw: &'a Json,
        kind: Id,
        depth: usize,
    ) -> Result<Pattern> {
        engine.charge(depth)?;
        if let Some(var) = raw.as_str() {
            ensure!(label(var), Invalid);
            if var == "_" {
                return Ok(Pattern::Ignore);
            }
            let next = self.variables.len();
            let &mut (position, previous) = self.variables.entry(var).or_insert((next, kind));
            ensure!(previous == kind, Incompatible);
            return Ok(Pattern::Variable(position));
        }
        let (tag, args) = engine.constructor(kind, raw)?;
        let patterns = args
            .map(|(arg, kind)| self.pattern(engine, arg, kind, depth + 1))
            .collect::<Result<_>>()?;
        Ok(Pattern::Constructor(tag.to_owned(), patterns))
    }

    fn expression(
        &mut self,
        engine: &mut Engine<'_>,
        raw: &'a Json,
        expected: Option<Id>,
        depth: usize,
    ) -> Result<Expr> {
        engine.charge(depth)?;
        match raw {
            Json::String(var) => {
                let &(position, kind) = self.variables.get(var.as_str()).context(Invalid)?;
                ensure!(Some(kind) == expected, Incompatible);
                Ok(Expr::Variable(position))
            }
            Json::Bool(value) => {
                ensure!(expected.is_none(), Incompatible);
                Ok(Expr::Truth(*value))
            }
            Json::Array(_) => {
                let kind = expected.context(Incompatible)?;
                let (name, args) = engine.constructor(kind, raw)?;
                let operands = self.operands(engine, args, depth)?;
                Ok(Expr::Construct(kind, name.to_owned(), operands))
            }
            Json::Object(map) if map.len() == 1 => {
                let name = map.get("assume").and_then(Json::as_str).context(Invalid)?;
                let id = self.import("assumption", name)?;
                let Type::Assumption(value) = engine.inspect_import(id, depth)? else {
                    bail!(Incompatible)
                };
                ensure!(value.kind() == expected, Incompatible);
                Ok(Expr::Assume(id, value))
            }
            Json::Object(map) if map.len() == 2 => {
                let name = map.get("call").and_then(Json::as_str).context(Invalid)?;
                let args = map.get("args").and_then(Json::as_array).context(Invalid)?;
                let definition;
                let (id, signature) = if name == "self" {
                    (self.id, self.signature)
                } else {
                    let id = self.import("function", name)?;
                    definition = engine.inspect_import(id, depth)?.function()?;
                    (id, &definition.signature)
                };
                let params = signature.parameters_for(expected)?;
                ensure!(args.len() == params.len(), Invalid);
                let typed = args.iter().zip(params).map(|(arg, (_, kind))| (arg, *kind));
                Ok(Expr::Call(id, self.operands(engine, typed, depth)?))
            }
            _ => bail!(Invalid),
        }
    }

    fn operands(
        &mut self,
        engine: &mut Engine<'_>,
        args: impl Iterator<Item = (&'a Json, Id)>,
        depth: usize,
    ) -> Result<Vec<Expr>> {
        args.map(|(arg, kind)| self.expression(engine, arg, Some(kind), depth + 1))
            .collect()
    }
}

type Variables<'a> = Vec<&'a Value>;

impl Pattern {
    fn matches<'a>(
        &'a self,
        engine: &mut Engine<'_>,
        value: &'a Value,
        vars: &mut Variables<'a>,
        depth: usize,
    ) -> Result<bool> {
        engine.charge(depth)?;
        match self {
            Self::Ignore => Ok(true),
            Self::Variable(i) if *i == vars.len() => {
                vars.push(value);
                Ok(true)
            }
            Self::Variable(i) => engine.same(vars[*i], value),
            Self::Constructor(name, patterns) => {
                let Value::Term {
                    constructor, args, ..
                } = value
                else {
                    bail!(Incompatible)
                };
                if name != constructor {
                    return Ok(false);
                }
                for (pattern, arg) in patterns.iter().zip(args.iter()) {
                    if !pattern.matches(engine, arg, vars, depth + 1)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
        }
    }
}

impl Expr {
    fn arguments(
        args: &[Self],
        engine: &mut Engine<'_>,
        vars: &Variables<'_>,
        depth: usize,
    ) -> Result<Vec<Value>> {
        args.iter()
            .map(|arg| arg.evaluate(engine, vars, depth + 1))
            .collect()
    }

    fn evaluate(
        &self,
        engine: &mut Engine<'_>,
        vars: &Variables<'_>,
        depth: usize,
    ) -> Result<Value> {
        engine.charge(depth)?;
        match self {
            Self::Variable(i) => Ok(vars[*i].clone()),
            Self::Truth(value) => Ok(Value::Truth { value: *value }),
            Self::Construct(schema, name, args) => {
                let args = Self::arguments(args, engine, vars, depth)?;
                if args.contains(&Value::Unknown) {
                    return Ok(Value::Unknown);
                }
                engine.construct(*schema, name, args)
            }
            Self::Assume(id, value) => {
                engine.require_admission(*id)?;
                engine.trace.assumptions.insert(*id);
                Ok(value.as_ref().clone())
            }
            Self::Call(id, args) => {
                let args = Self::arguments(args, engine, vars, depth)?;
                if args.contains(&Value::Unknown) {
                    // The expression was type-checked at binding. Charge the
                    // signature request without executing the dependent body.
                    engine.inspect_import(*id, depth + 1)?;
                    return Ok(Value::Unknown);
                }
                engine.call(*id, &args, depth + 1)
            }
        }
    }
}

impl Clause {
    pub fn evaluate(
        clauses: &[Self],
        program: Id,
        engine: &mut Engine<'_>,
        inputs: &[Value],
        depth: usize,
    ) -> Result<Value> {
        let mut args = std::borrow::Cow::Borrowed(inputs);
        'restart: loop {
            let mut vars = Variables::new();
            'select: for case in clauses {
                vars.clear();
                for (pattern, value) in case.when.iter().zip(args.iter()) {
                    if !pattern.matches(engine, value, &mut vars, depth)? {
                        continue 'select;
                    }
                }
                match case.guard.evaluate(engine, &vars, depth)? {
                    Value::Unknown => return Ok(Value::Unknown),
                    Value::Truth { value: false } => continue,
                    _ => {}
                }
                // A direct self call replaces the current arguments. It consumes
                // the same finite budget without growing the host call stack.
                if let Expr::Call(id, next) = &case.then
                    && *id == program
                {
                    engine.charge(depth)?;
                    args = std::borrow::Cow::Owned(Expr::arguments(next, engine, &vars, depth)?);
                    if args.contains(&Value::Unknown) {
                        return Ok(Value::Unknown);
                    }
                    continue 'restart;
                }
                return case.then.evaluate(engine, &vars, depth);
            }
            bail!(NoCase(program))
        }
    }
}
