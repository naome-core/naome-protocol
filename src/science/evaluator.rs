//! Ordered equations for agent-defined functions and proof checkers. Resolve
//! every case before selection, including imports in branches not taken.
use super::{
    Engine, Id,
    Problem::*,
    Value,
    definition::{Bindings, Type, label},
    program::{Program, Signature},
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Equation {
    when: Vec<Json>,
    #[serde(default = "always")]
    guard: Json,
    then: Json,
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
    Assume(Id),
    Call(Id, Vec<Expr>),
}

impl Equations {
    pub fn bind(
        self,
        id: Id,
        links: &mut Bindings<'_>,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<Program> {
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
        let mut clauses = Vec::new();
        for case in self.cases {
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
        Ok(signature.with_cases(id, clauses))
    }
}

/// Each name is local to one definition. Pattern variables are local to one case.
struct Compiler<'a, 'doc> {
    id: Id,
    signature: &'a Signature,
    links: &'a mut Bindings<'doc>,
    imports: BTreeMap<(&'static str, String), Id>,
    variables: BTreeMap<String, (usize, Id)>,
}

impl Compiler<'_, '_> {
    fn import(&mut self, role: &'static str, name: &str) -> Result<Id> {
        ensure!(label(name) && name != "self", Invalid);
        let key = (role, name.to_owned());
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
        raw: &Json,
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
            let &mut (position, previous) =
                self.variables.entry(var.to_owned()).or_insert((next, kind));
            ensure!(previous == kind, Incompatible);
            return Ok(Pattern::Variable(position));
        }
        let (tag, args, kinds) = engine.constructor(kind, raw)?;
        let patterns = args
            .iter()
            .zip(kinds)
            .map(|(arg, kind)| self.pattern(engine, arg, kind, depth + 1))
            .collect::<Result<_>>()?;
        Ok(Pattern::Constructor(tag.to_owned(), patterns))
    }

    fn expression(
        &mut self,
        engine: &mut Engine<'_>,
        raw: &Json,
        expected: Option<Id>,
        depth: usize,
    ) -> Result<Expr> {
        engine.charge(depth)?;
        match raw {
            Json::String(var) => {
                let &(position, kind) = self.variables.get(var).context(Invalid)?;
                ensure!(Some(kind) == expected, Incompatible);
                Ok(Expr::Variable(position))
            }
            Json::Bool(value) => {
                ensure!(expected.is_none(), Incompatible);
                Ok(Expr::Truth(*value))
            }
            Json::Array(_) => {
                let kind = expected.context(Incompatible)?;
                let (name, args, kinds) = engine.constructor(kind, raw)?;
                let operands = self.operands(engine, args, kinds.into_iter(), depth)?;
                Ok(Expr::Construct(kind, name.to_owned(), operands))
            }
            Json::Object(map) if map.len() == 1 => {
                let name = map.get("assume").and_then(Json::as_str).context(Invalid)?;
                let id = self.import("assumption", name)?;
                let t = engine.definition(id, depth)?;
                ensure!(
                    matches!(&*t, Type::Assumption(value) if value.kind() == expected),
                    Incompatible
                );
                Ok(Expr::Assume(id))
            }
            Json::Object(map) if map.len() == 2 => {
                let name = map.get("call").and_then(Json::as_str).context(Invalid)?;
                let args = map.get("args").and_then(Json::as_array).context(Invalid)?;
                let definition;
                let (id, signature) = if name == "self" {
                    (self.id, self.signature)
                } else {
                    let id = self.import("function", name)?;
                    definition = engine.definition(id, depth)?;
                    (id, &definition.function()?.signature)
                };
                let params = signature.parameters_for(expected)?;
                let kinds = params.iter().map(|(_, kind)| *kind);
                Ok(Expr::Call(id, self.operands(engine, args, kinds, depth)?))
            }
            _ => bail!(Invalid),
        }
    }

    fn operands(
        &mut self,
        engine: &mut Engine<'_>,
        args: &[Json],
        kinds: impl ExactSizeIterator<Item = Id>,
        depth: usize,
    ) -> Result<Vec<Expr>> {
        ensure!(kinds.len() == args.len(), Invalid);
        args.iter()
            .zip(kinds)
            .map(|(arg, kind)| self.expression(engine, arg, Some(kind), depth + 1))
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
                engine.construct(*schema, name, args)
            }
            Self::Assume(id) => {
                let Type::Assumption(value) = &*engine.types[id] else {
                    bail!(Incompatible)
                };
                engine.assumptions.insert(*id);
                Ok(value.clone())
            }
            Self::Call(id, args) => {
                let args = Self::arguments(args, engine, vars, depth)?;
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
            'select: for case in clauses {
                let mut vars = Variables::new();
                for (pattern, value) in case.when.iter().zip(args.iter()) {
                    if !pattern.matches(engine, value, &mut vars, depth)? {
                        continue 'select;
                    }
                }
                if !case.guard.evaluate(engine, &vars, depth)?.truth()? {
                    continue;
                }
                // A direct self call replaces the current arguments. It consumes
                // the same finite budget without growing the host call stack.
                if let Expr::Call(id, next) = &case.then
                    && *id == program
                {
                    engine.charge(depth)?;
                    args = std::borrow::Cow::Owned(Expr::arguments(next, engine, &vars, depth)?);
                    continue 'restart;
                }
                return case.then.evaluate(engine, &vars, depth);
            }
            bail!(NoCase(program))
        }
    }
}
