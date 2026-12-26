//! Both straight-line programs and recursive evaluators use the same typed
//! call boundary. Neither can look up an ambient name or invoke host code.
use super::{
    Engine, Fraction, Id, MAX_ARITY, MAX_STEPS,
    Problem::*,
    Value,
    definition::{Bindings, Named, Type, label},
    evaluator::Cases,
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Body {
    parameters: Vec<String>,
    steps: Vec<Op>,
    #[serde(default)]
    requires: Vec<usize>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Op {
    Input {
        name: String,
    },
    Constant {
        value: Fraction,
    },
    Symbol {
        term: String,
    },
    Field {
        record: usize,
        name: String,
    },
    At {
        sequence: usize,
        index: usize,
    },
    Add {
        left: usize,
        right: usize,
    },
    Subtract {
        left: usize,
        right: usize,
    },
    Multiply {
        left: usize,
        right: usize,
    },
    Divide {
        left: usize,
        right: usize,
    },
    Equal {
        left: usize,
        right: usize,
    },
    Greater {
        left: usize,
        right: usize,
    },
    And {
        left: usize,
        right: usize,
    },
    Or {
        left: usize,
        right: usize,
    },
    Not {
        input: usize,
    },
    Choose {
        condition: usize,
        yes: usize,
        no: usize,
    },
    Call {
        args: Vec<usize>,
    },
    Fold {
        sequence: usize,
        initial: usize,
        #[serde(default)]
        args: Vec<usize>,
    },
}
use Op::*;

pub(super) struct Program {
    pub signature: Signature,
    code: Code,
}

enum Code {
    Steps {
        steps: Vec<(Op, Option<Id>)>,
        requires: Vec<usize>,
    },
    Cases(Cases),
}

pub(super) struct Signature {
    pub parameters: Vec<(String, Id)>,
    pub output: Option<Id>,
}

impl Signature {
    pub fn bind(
        names: Vec<String>,
        links: &mut Bindings<'_>,
        method: bool,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<Self> {
        ensure!((1..=MAX_ARITY).contains(&names.len()), Invalid);
        let mut parameters = Vec::new();
        for name in names {
            ensure!(label(&name), Invalid);
            let kind = links.named("parameter", &name)?;
            engine.definition(kind, depth)?.data_type()?;
            parameters.push((name, kind));
        }
        let output = if method {
            let kind = links.one("result-type")?;
            engine.definition(kind, depth)?.data_type()?;
            Some(kind)
        } else {
            None
        };
        Ok(Self { parameters, output })
    }

    pub fn argument_types(&self, expected: Option<Id>) -> Result<Vec<Id>> {
        ensure!(self.output == expected, Incompatible);
        Ok(self.parameters.iter().map(|(_, kind)| *kind).collect())
    }

    pub fn with_cases(self, cases: Cases) -> Program {
        Program {
            signature: self,
            code: Code::Cases(cases),
        }
    }
}

impl Body {
    // All non-result steps must feed a later step or a prerequisite.
    // Check this once, even when a fold invokes the program many times.
    fn check_flow(&self) -> Result<()> {
        let mut used = vec![false; self.steps.len()];
        let mut names = BTreeSet::new();
        for (i, op) in self.steps.iter().enumerate() {
            let mut mark = |index: &usize| -> Result<()> {
                ensure!(*index < i, Invalid);
                used[*index] = true;
                Ok(())
            };
            match op {
                Input { name } => {
                    names.insert(name);
                }
                Constant { .. } | Symbol { .. } => {}
                Field { record, .. } => mark(record)?,
                At { sequence, .. } => mark(sequence)?,
                Not { input } => mark(input)?,
                Add { left, right }
                | Subtract { left, right }
                | Multiply { left, right }
                | Divide { left, right }
                | Equal { left, right }
                | Greater { left, right }
                | And { left, right }
                | Or { left, right } => {
                    mark(left)?;
                    mark(right)?;
                }
                Choose { condition, yes, no } => {
                    mark(condition)?;
                    mark(yes)?;
                    mark(no)?;
                }
                Call { args } => args.iter().try_for_each(mark)?,
                Fold {
                    sequence,
                    initial,
                    args,
                } => {
                    mark(sequence)?;
                    mark(initial)?;
                    args.iter().try_for_each(mark)?;
                }
            }
        }
        for &i in &self.requires {
            *used.get_mut(i).context(Invalid)? = true;
        }
        used.pop();
        ensure!(
            used.into_iter().all(|u| u) && self.parameters.iter().collect::<BTreeSet<_>>() == names,
            Invalid
        );
        Ok(())
    }

    pub fn bind(
        self,
        links: &mut Bindings<'_>,
        method: bool,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<Program> {
        ensure!(
            (1..=MAX_STEPS).contains(&self.steps.len()) && self.requires.len() <= MAX_STEPS,
            Invalid
        );
        self.check_flow()?;
        let signature = Signature::bind(self.parameters, links, method, engine, depth)?;
        let mut steps = Vec::new();
        for (i, step) in self.steps.into_iter().enumerate() {
            let role = match &step {
                Constant { .. } => Some("unit"),
                Symbol { .. } => Some("vocabulary"),
                Multiply { .. } | Divide { .. } => Some("result-kind"),
                Call { args } | Fold { args, .. } => {
                    ensure!(args.len() <= MAX_ARITY, Invalid);
                    Some("function")
                }
                _ => None,
            };
            let reference = if let Some(role) = role {
                let id = links.named(role, &i.to_string())?;
                engine.definition(id, depth)?;
                Some(id)
            } else {
                None
            };
            steps.push((step, reference));
        }
        Ok(Program {
            signature,
            code: Code::Steps {
                steps,
                requires: self.requires,
            },
        })
    }
}

impl Engine<'_> {
    pub(super) fn apply(
        &mut self,
        method: Id,
        mut inputs: Named<'_>,
        depth: usize,
    ) -> Result<Value> {
        let t = self.definition(method, depth)?;
        let Type::Program(program) = &*t else {
            bail!(Incompatible)
        };
        let mut args = Vec::new();
        for (name, _) in &program.signature.parameters {
            let id = inputs.remove(name.as_str()).context(Invalid)?;
            args.push(self.data(id, depth + 1)?);
        }
        ensure!(inputs.is_empty(), Invalid);
        self.run(program, &args, depth)
    }

    pub(super) fn call(&mut self, id: Id, inputs: &[Value], depth: usize) -> Result<Value> {
        let t = self.definition(id, depth)?;
        let Type::Program(program) = &*t else {
            bail!(Incompatible)
        };
        self.run(program, inputs, depth)
    }

    fn run(&mut self, p: &Program, args: &[Value], depth: usize) -> Result<Value> {
        let parameters = &p.signature.parameters;
        ensure!(
            args.len() == parameters.len()
                && args
                    .iter()
                    .zip(parameters)
                    .all(|(v, (_, kind))| v.kind() == Some(*kind)),
            Incompatible
        );
        let result = match &p.code {
            Code::Cases(cases) => cases.evaluate(self, args, depth)?,
            Code::Steps { steps, requires } => {
                let inputs = parameters
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .zip(args)
                    .collect::<BTreeMap<_, _>>();
                let mut registers = Vec::with_capacity(steps.len());
                for (op, reference) in steps {
                    self.charge(depth)?;
                    let value = self.execute(op, *reference, &inputs, &registers, depth)?;
                    registers.push(value);
                }
                for &i in requires {
                    ensure!(registers[i].truth()?, Prerequisite);
                }
                registers.pop().context(Invalid)?
            }
        };
        ensure!(result.kind() == p.signature.output, Incompatible);
        Ok(result)
    }

    fn execute(
        &mut self,
        op: &Op,
        reference: Option<Id>,
        inputs: &BTreeMap<&str, &Value>,
        registers: &[Value],
        depth: usize,
    ) -> Result<Value> {
        let get = |i: usize| registers.get(i).context(Invalid);
        Ok(match op {
            Input { name } => inputs[name.as_str()].clone(),
            Constant { value } => self.normalize(reference.context(Invalid)?, *value, depth + 1)?,
            Symbol { term } => {
                let vocabulary = reference.context(Invalid)?;
                ensure!(
                    matches!(&*self.types[&vocabulary],Type::Vocabulary(terms) if terms.contains(term)),
                    Incompatible
                );
                Value::Symbol {
                    vocabulary,
                    term: term.clone(),
                }
            }
            Field { record, name } => {
                let mut group = self.group(get(*record)?, false)?;
                self.values[&group.named("field", name)?].clone()
            }
            At { sequence, index } => {
                let mut group = self.group(get(*sequence)?, true)?;
                self.values[&group.named("item", &index.to_string())?].clone()
            }
            Add { left, right }
            | Subtract { left, right }
            | Multiply { left, right }
            | Divide { left, right } => {
                self.arithmetic(op, get(*left)?, get(*right)?, reference)?
            }
            Equal { left, right } => {
                let (l, r) = (get(*left)?, get(*right)?);
                ensure!(!matches!(l, Value::Group { .. }), Incompatible);
                Value::Truth {
                    value: self.same(l, r)?,
                }
            }
            Greater { left, right } => {
                let (a, x) = get(*left)?.number()?;
                let (b, y) = get(*right)?.number()?;
                ensure!(a == b, Incompatible);
                Value::Truth { value: x > y }
            }
            And { left, right } | Or { left, right } => {
                let (x, y) = (get(*left)?.truth()?, get(*right)?.truth()?);
                Value::Truth {
                    value: if matches!(op, And { .. }) {
                        x && y
                    } else {
                        x || y
                    },
                }
            }
            Not { input } => Value::Truth {
                value: !get(*input)?.truth()?,
            },
            Choose { condition, yes, no } => {
                let (a, b) = (get(*yes)?, get(*no)?);
                ensure!(a.kind() == b.kind(), Incompatible);
                if get(*condition)?.truth()? {
                    a.clone()
                } else {
                    b.clone()
                }
            }
            Call { args } => {
                let values = args
                    .iter()
                    .map(|&i| get(i).cloned())
                    .collect::<Result<Vec<_>>>()?;
                self.call(reference.context(Invalid)?, &values, depth + 1)?
            }
            Fold {
                sequence,
                initial,
                args,
            } => {
                let items = self.group(get(*sequence)?, true)?.indexed("item")?;
                let mut state = get(*initial)?.clone();
                let extra = args
                    .iter()
                    .map(|&i| get(i).cloned())
                    .collect::<Result<Vec<_>>>()?;
                for item in items {
                    let mut params = vec![state.clone(), self.values[&item].clone()];
                    params.extend_from_slice(&extra);
                    let next = self.call(reference.context(Invalid)?, &params, depth + 1)?;
                    ensure!(next.kind() == state.kind(), Incompatible);
                    state = next;
                }
                state
            }
        })
    }

    fn group(&self, value: &Value, sequence: bool) -> Result<Bindings<'_>> {
        let Value::Group { schema, record } = value else {
            bail!(Incompatible)
        };
        ensure!(
            matches!(&*self.types[schema], Type::Sequence(_)) == sequence,
            Incompatible
        );
        Bindings::new(self.document(*record)?)
    }

    fn arithmetic(
        &self,
        op: &Op,
        left: &Value,
        right: &Value,
        output: Option<Id>,
    ) -> Result<Value> {
        let (a, x) = left.number()?;
        let (b, y) = right.number()?;
        let (dim_a, delta_a) = self.types[&a].scalar()?;
        let (dim_b, delta_b) = self.types[&b].scalar()?;
        let (quantity, value) = match op {
            Add { .. } | Subtract { .. } => {
                let sub = matches!(op, Subtract { .. });
                let kind = match (delta_a, delta_b) {
                    (None, None) if a == b => a,
                    (Some(d), None) if b == d => a,
                    (None, Some(d)) if a == d && !sub => b,
                    (Some(d), Some(_)) if a == b && sub => d,
                    _ => bail!(Incompatible),
                };
                (kind, x.plus(y, sub)?)
            }
            Multiply { .. } | Divide { .. } => {
                let kind = output.context(Invalid)?;
                let (dim, delta) = self.types[&kind].scalar()?;
                ensure!(
                    delta_a.is_none() && delta_b.is_none() && delta.is_none(),
                    Incompatible
                );
                let divide = matches!(op, Divide { .. });
                let mut expected = dim_a.clone();
                expected.add(dim_b, if divide { -1 } else { 1 })?;
                ensure!(&expected == dim, Incompatible);
                (kind, x.product(y, divide)?)
            }
            _ => bail!(Invalid),
        };
        Ok(Value::Number {
            quantity,
            value,
            unit: None,
        })
    }
}
