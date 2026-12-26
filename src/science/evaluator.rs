//! Ordered equations for agent-defined functions and proof checkers. Resolve
//! every case before selection, including imports in branches not taken.
use super::{
    Engine, Id, MAX_STEPS,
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

pub(super) struct Cases {
    id: Id,
    clauses: Vec<Clause>,
}

struct Clause {
    when: Vec<Pattern>,
    guard: Expr,
    then: Expr,
}

enum Pattern {
    Variable(String),
    Constructor(String, Vec<Pattern>),
}

enum Expr {
    Variable(String),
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
        ensure!((1..=MAX_STEPS).contains(&self.cases.len()), Invalid);
        let method = links.contains("result-type");
        let signature = Signature::bind(self.parameters, links, method, engine, depth)?;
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
        Ok(signature.with_cases(Cases { id, clauses }))
    }
}

/// Each name is local to one definition. Pattern variables are local to one case.
struct Compiler<'a, 'doc> {
    id: Id,
    signature: &'a Signature,
    links: &'a mut Bindings<'doc>,
    imports: BTreeMap<(&'static str, String), Id>,
    variables: BTreeMap<String, Id>,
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
            if var != "_"
                && let Some(previous) = self.variables.insert(var.to_owned(), kind)
            {
                ensure!(previous == kind, Incompatible);
            }
            return Ok(Pattern::Variable(var.to_owned()));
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
                let kind = *self.variables.get(var).context(Invalid)?;
                ensure!(Some(kind) == expected, Incompatible);
                Ok(Expr::Variable(var.clone()))
            }
            Json::Bool(value) => {
                ensure!(expected.is_none(), Incompatible);
                Ok(Expr::Truth(*value))
            }
            Json::Array(_) => {
                let kind = expected.context(Incompatible)?;
                let (name, args, kinds) = engine.constructor(kind, raw)?;
                let operands = self.operands(engine, args, kinds, depth)?;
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
                let (id, kinds) = if name == "self" {
                    (self.id, self.signature.argument_types(expected)?)
                } else {
                    let id = self.import("function", name)?;
                    let function = engine.definition(id, depth)?;
                    let Type::Program(program) = &*function else {
                        bail!(Incompatible)
                    };
                    (id, program.signature.argument_types(expected)?)
                };
                Ok(Expr::Call(id, self.operands(engine, args, kinds, depth)?))
            }
            _ => bail!(Invalid),
        }
    }

    fn operands(
        &mut self,
        engine: &mut Engine<'_>,
        args: &[Json],
        kinds: Vec<Id>,
        depth: usize,
    ) -> Result<Vec<Expr>> {
        ensure!(kinds.len() == args.len(), Invalid);
        args.iter()
            .zip(kinds)
            .map(|(arg, kind)| self.expression(engine, arg, Some(kind), depth + 1))
            .collect()
    }
}

type Variables<'a> = BTreeMap<&'a str, &'a Value>;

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
            Self::Variable(name) if name == "_" => Ok(true),
            Self::Variable(name) => match vars.insert(name, value) {
                Some(bound) => engine.same(bound, value),
                None => Ok(true),
            },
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
            Self::Variable(name) => Ok(vars[name.as_str()].clone()),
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

impl Cases {
    pub fn evaluate(
        &self,
        engine: &mut Engine<'_>,
        inputs: &[Value],
        depth: usize,
    ) -> Result<Value> {
        let mut args = inputs.to_vec();
        'restart: loop {
            'select: for case in &self.clauses {
                let mut vars = Variables::new();
                for (pattern, value) in case.when.iter().zip(&args) {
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
                    && *id == self.id
                {
                    engine.charge(depth)?;
                    args = Expr::arguments(next, engine, &vars, depth)?;
                    continue 'restart;
                }
                return case.then.evaluate(engine, &vars, depth);
            }
            bail!(NoCase(self.id))
        }
    }
}
