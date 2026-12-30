//! Ordered equations for agent-defined functions and proof checkers. Resolve
//! every case before selection, including imports in branches not taken.
use super::{
    Engine,
    Problem::*,
    Value, check_record, check_type,
    definition::{Binder, Bindings, Type, label},
    program::{Code, Program, Signature},
};
use crate::prelude::*;
use serde_json::Value as Json;
use std::rc::Rc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Equations {
    parameters: Vec<String>,
    cases: Vec<Equation>,
}

json_object! {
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
    Assume(Id, Rc<Value>),
    // None refers to the current program without forming an ownership cycle.
    Call(Option<Rc<Program>>, Vec<Expr>),
}

impl Equations {
    pub fn bind(self, ctx: &mut Binder<'_, '_>) -> Result<Type> {
        check_record(
            !self.cases.is_empty() && ctx.engine.meter.program_steps.permits(self.cases.len()),
        )?;
        let signature = ctx.signature(self.parameters)?;
        let depth = ctx.depth;
        let mut compiler = Compiler {
            signature: &signature,
            links: &mut ctx.links,
            engine: ctx.engine,
            imports: BTreeMap::new(),
            variables: BTreeMap::new(),
        };
        let mut clauses = Vec::with_capacity(self.cases.len());
        for case in &self.cases {
            check_record(case.when.len() == signature.parameters.len())?;
            compiler.variables.clear();
            let when = case
                .when
                .iter()
                .zip(&signature.parameters)
                .map(|(pattern, (_, kind))| compiler.pattern(pattern, *kind, depth))
                .collect::<Result<_>>()?;
            let guard = compiler.expression(&case.guard, None, depth)?;
            let then = compiler.expression(&case.then, signature.output, depth)?;
            clauses.push(Clause { when, guard, then });
        }
        // An explicitly listed library can have entries absent from every case.
        // Validate their roles, declarations and signatures in stable name order.
        for role in ["assumption", "function"] {
            for (name, import) in ctx.links.take(role) {
                check_record(label(name) && name != "self")?;
                let bound = ctx.engine.inspect_import(import, depth)?;
                if role == "assumption" {
                    check_type(matches!(bound, Type::Assumption(_)))?;
                } else {
                    bound.function()?;
                }
            }
        }
        Ok(signature.program(ctx.id, Code::Cases(clauses)))
    }
}

/// Each name is local to one definition. Pattern variables are local to one case.
struct Compiler<'a, 'doc> {
    signature: &'a Signature,
    links: &'a mut Bindings<'doc>,
    engine: &'a mut Engine<'doc>,
    imports: BTreeMap<(&'static str, &'a str), Id>,
    variables: BTreeMap<&'a str, (usize, Id)>,
}

impl<'a> Compiler<'a, '_> {
    fn import(&mut self, role: &'static str, name: &'a str, depth: usize) -> Result<(Id, Type)> {
        check_record(label(name) && name != "self")?;
        let id = *check_once(self.imports.entry((role, name)), || {
            self.links.named(role, name)
        })?;
        Ok((id, self.engine.inspect_import(id, depth)?))
    }

    fn pattern(&mut self, raw: &'a Json, kind: Id, depth: usize) -> Result<Pattern> {
        self.engine.charge(depth)?;
        if let Some(var) = raw.as_str() {
            check_record(label(var))?;
            if var == "_" {
                return Ok(Pattern::Ignore);
            }
            let next = self.variables.len();
            let &mut (position, previous) = self.variables.entry(var).or_insert((next, kind));
            check_type(previous == kind)?;
            return Ok(Pattern::Variable(position));
        }
        let (tag, args) = self.engine.constructor(kind, raw)?;
        let patterns = args
            .map(|(arg, kind)| self.pattern(arg, kind, depth + 1))
            .collect::<Result<_>>()?;
        Ok(Pattern::Constructor(tag.to_owned(), patterns))
    }

    fn expression(&mut self, raw: &'a Json, expected: Option<Id>, depth: usize) -> Result<Expr> {
        self.engine.charge(depth)?;
        match raw {
            Json::String(var) => {
                let &(position, kind) = self.variables.get(var.as_str()).context(Invalid)?;
                check_type(Some(kind) == expected)?;
                Ok(Expr::Variable(position))
            }
            Json::Bool(value) => {
                check_type(expected.is_none())?;
                Ok(Expr::Truth(*value))
            }
            Json::Array(_) => {
                let kind = expected.context(Incompatible)?;
                let (name, args) = self.engine.constructor(kind, raw)?;
                let operands = self.operands(args, depth)?;
                Ok(Expr::Construct(kind, name.to_owned(), operands))
            }
            Json::Object(map) if map.len() == 1 => {
                let name = map.get("assume").and_then(Json::as_str).context(Invalid)?;
                let (id, Type::Assumption(value)) = self.import("assumption", name, depth)? else {
                    bail!(Incompatible)
                };
                check_type(value.kind() == expected)?;
                Ok(Expr::Assume(id, value))
            }
            Json::Object(map) if map.len() == 2 => {
                let name = map.get("call").and_then(Json::as_str).context(Invalid)?;
                let args = map.get("args").and_then(Json::as_array).context(Invalid)?;
                let callee = (name != "self")
                    .then(|| self.import("function", name, depth)?.1.function())
                    .transpose()?;
                let signature = callee.as_ref().map_or(self.signature, |p| &p.signature);
                let params = signature.parameters_for(expected)?;
                check_record(args.len() == params.len())?;
                let typed = args.iter().zip(params).map(|(arg, (_, kind))| (arg, *kind));
                let args = self.operands(typed, depth)?;
                Ok(Expr::Call(callee, args))
            }
            _ => bail!(Invalid),
        }
    }

    fn operands(
        &mut self,
        args: impl Iterator<Item = (&'a Json, Id)>,
        depth: usize,
    ) -> Result<Vec<Expr>> {
        args.map(|(arg, kind)| self.expression(arg, Some(kind), depth + 1))
            .collect()
    }
}

struct Frame<'a> {
    current: &'a Program,
    vars: Vec<&'a Value>,
}

impl Pattern {
    fn matches<'a>(
        &'a self,
        engine: &mut Engine<'_>,
        value: &'a Value,
        vars: &mut Vec<&'a Value>,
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

impl Frame<'_> {
    fn arguments(
        &self,
        args: &[Expr],
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<Vec<Value>> {
        args.iter()
            .map(|arg| self.evaluate(arg, engine, depth + 1))
            .collect()
    }

    fn evaluate(&self, expr: &Expr, engine: &mut Engine<'_>, depth: usize) -> Result<Value> {
        engine.charge(depth)?;
        Ok(match expr {
            Expr::Variable(i) => self.vars[*i].clone(),
            Expr::Truth(value) => Value::Truth { value: *value },
            Expr::Assume(id, value) => {
                engine.require_admission(*id)?;
                engine.trace.assumptions.insert(*id);
                value.as_ref().clone()
            }
            Expr::Construct(schema, name, args) => {
                let args = self.arguments(args, engine, depth)?;
                if args.contains(&Value::Unknown) {
                    return Ok(Value::Unknown);
                }
                engine.construct(*schema, name, args)?
            }
            Expr::Call(callee, args) => {
                let program = callee.as_deref().unwrap_or(self.current);
                let args = self.arguments(args, engine, depth)?;
                engine.invoke(program, &args, depth + 1)?
            }
        })
    }
}

impl Clause {
    pub fn evaluate(
        clauses: &[Self],
        program: &Program,
        engine: &mut Engine<'_>,
        inputs: &[Value],
        depth: usize,
    ) -> Result<Value> {
        let mut args = std::borrow::Cow::Borrowed(inputs);
        'restart: loop {
            let mut frame = Frame {
                current: program,
                vars: Vec::new(),
            };
            'select: for case in clauses {
                frame.vars.clear();
                for (pattern, value) in case.when.iter().zip(args.iter()) {
                    if !pattern.matches(engine, value, &mut frame.vars, depth)? {
                        continue 'select;
                    }
                }
                match frame.evaluate(&case.guard, engine, depth)? {
                    Value::Unknown => return Ok(Value::Unknown),
                    Value::Truth { value: false } => continue,
                    _ => {}
                }
                // A direct self call replaces the current arguments. It consumes
                // the same finite budget without growing the host call stack.
                if let Expr::Call(None, next) = &case.then {
                    engine.charge(depth)?;
                    args = std::borrow::Cow::Owned(frame.arguments(next, engine, depth)?);
                    if args.contains(&Value::Unknown) {
                        return Ok(Value::Unknown);
                    }
                    continue 'restart;
                }
                return frame.evaluate(&case.then, engine, depth);
            }
            bail!(NoCase(program.id))
        }
    }
}
