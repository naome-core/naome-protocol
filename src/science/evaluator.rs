//! Ordered equations for agent-defined functions and proof checkers. Resolve
//! every case before selection, including imports in branches not taken.
use super::{
    Engine,
    Problem::*,
    Value, check_record, check_type,
    definition::{Bindings, Type, label},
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
    pub fn bind(
        self,
        id: Id,
        links: &mut Bindings<'_>,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<Type> {
        check_record(
            !self.cases.is_empty() && engine.meter.program_steps.permits(self.cases.len()),
        )?;
        let signature = Signature::bind(self.parameters, links, engine, depth)?;
        let mut compiler = Compiler {
            signature: &signature,
            links,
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
                check_record(label(name) && name != "self")?;
                let bound = engine.inspect_import(import, depth)?;
                if role == "assumption" {
                    check_type(matches!(bound, Type::Assumption(_)))?;
                } else {
                    bound.function()?;
                }
            }
        }
        Ok(signature.program(id, Code::Cases(clauses)))
    }
}

/// Each name is local to one definition. Pattern variables are local to one case.
struct Compiler<'a, 'doc> {
    signature: &'a Signature,
    links: &'a mut Bindings<'doc>,
    imports: BTreeMap<(&'static str, &'a str), Id>,
    variables: BTreeMap<&'a str, (usize, Id)>,
}

impl<'a> Compiler<'a, '_> {
    fn import(&mut self, role: &'static str, name: &'a str) -> Result<Id> {
        check_record(label(name) && name != "self")?;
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
            check_record(label(var))?;
            if var == "_" {
                return Ok(Pattern::Ignore);
            }
            let next = self.variables.len();
            let &mut (position, previous) = self.variables.entry(var).or_insert((next, kind));
            check_type(previous == kind)?;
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
                check_type(Some(kind) == expected)?;
                Ok(Expr::Variable(position))
            }
            Json::Bool(value) => {
                check_type(expected.is_none())?;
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
                check_type(value.kind() == expected)?;
                Ok(Expr::Assume(id, value))
            }
            Json::Object(map) if map.len() == 2 => {
                let name = map.get("call").and_then(Json::as_str).context(Invalid)?;
                let args = map.get("args").and_then(Json::as_array).context(Invalid)?;
                let callee = (name != "self")
                    .then(|| engine.import_function(self.import("function", name)?, depth))
                    .transpose()?;
                let signature = callee.as_ref().map_or(self.signature, |p| &p.signature);
                let params = signature.parameters_for(expected)?;
                check_record(args.len() == params.len())?;
                let typed = args.iter().zip(params).map(|(arg, (_, kind))| (arg, *kind));
                let args = self.operands(engine, typed, depth)?;
                Ok(Expr::Call(callee, args))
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
                // Charge a pending call's signature even if its body is skipped.
                if args.contains(&Value::Unknown) {
                    engine.request_definition(program.id, depth + 1, true)?;
                    return Ok(Value::Unknown);
                }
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
