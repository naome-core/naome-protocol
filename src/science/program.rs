//! Programs, recursive evaluators and machines share a typed call boundary.
//! Calls resolve through explicit bindings and cannot invoke host code.
use super::{
    Engine, Fraction, Id,
    Problem::*,
    Value,
    definition::{Bindings, Named, Type, label},
    evaluator::Clause,
    evidence::{Evidence, ObservationRoles, Predicate, Ranges, RecordInput, Test},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Body {
    predicate: Option<String>,
    parameters: Vec<String>,
    steps: Vec<Op>,
    #[serde(default)]
    requires: Vec<usize>,
    #[serde(default, deserialize_with = "crate::profile::unique_json::set")]
    recorded: BTreeSet<String>,
    #[serde(default, deserialize_with = "crate::profile::unique_json::set")]
    unmeasured: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binary {
    left: usize,
    right: usize,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Op {
    Observe(Box<Test>),
    Read(Box<RecordInput>),
    Ranges(Box<Ranges>),
    Score {
        input: usize,
    },
    Decide {
        when: usize,
        support: usize,
        refute: usize,
    },
    Open {
        condition: usize,
        yes: String,
        no: Option<String>,
    },
    Input {
        name: String,
        #[serde(skip)]
        position: usize,
    },
    Constant {
        #[serde(deserialize_with = "Fraction::buffered")]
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
    Length {
        sequence: usize,
    },
    Add(Binary),
    Subtract(Binary),
    Multiply(Binary),
    Divide(Binary),
    Equal(Binary),
    Greater(Binary),
    And(Binary),
    Or(Binary),
    IsInteger {
        input: usize,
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
        aligned: Vec<usize>,
        #[serde(default)]
        args: Vec<usize>,
    },
}
use Op::*;

pub(crate) const MACHINE_OPERATIONS: [&str; 4] = ["initialize", "halt", "step", "output"];

/// An unresolved choice still has the type of its arms. Keep that type
/// inside the program so later checks never need a fabricated value.
#[derive(Clone)]
pub(super) enum Register {
    Known(Value),
    Pending(Option<Id>),
}
use Register::{Known, Pending};

impl Register {
    fn truth(test: Option<bool>) -> Self {
        test.map_or(Pending(None), |value| Known(Value::Truth { value }))
    }

    fn kind(&self) -> Option<Id> {
        match self {
            Known(value) => value.kind(),
            Pending(kind) => *kind,
        }
    }

    fn condition(&self) -> Result<Option<bool>> {
        match self {
            Known(value) => value.truth().map(Some),
            Pending(None) => Ok(None),
            Pending(Some(_)) => bail!(Incompatible),
        }
    }
}

pub(super) struct Program {
    pub signature: Signature,
    code: Code,
}

pub(super) struct Instructions {
    steps: Vec<(Op, Option<Id>)>,
    requires: Vec<usize>,
}

pub(super) enum Code {
    Wasm(super::portable::Module),
    Steps(Instructions),
    Cases { id: Id, clauses: Vec<Clause> },
    Machine { id: Id, operations: [Id; 4] },
}

#[derive(Default)]
pub(super) struct Signature {
    pub parameters: Vec<(String, Id)>,
    pub output: Option<Id>,
    pub predicate: Option<Box<Predicate>>,
}

impl Signature {
    // A machine binds four ordinary programs, with the initial result fixing the state type.
    pub fn machine(
        self,
        id: Id,
        links: &mut Bindings<'_>,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<Type> {
        let [init, halt, step, output] = MACHINE_OPERATIONS.map(|role| links.one(role));
        let [initialize, halt, step, output] = [init?, halt?, step?, output?];
        let init = &engine
            .inspect_import(initialize, depth)?
            .function()?
            .signature;
        let state = init.output.context(Incompatible)?;
        init.check_inputs(self.kinds())?;
        for (function, result) in [(halt, None), (step, Some(state)), (output, self.output)] {
            let signature = &engine
                .inspect_import(function, depth)?
                .function()?
                .signature;
            ensure!(signature.output == result, Incompatible);
            signature.check_inputs([Some(state)].into_iter())?;
        }
        Ok(self.program(Code::Machine {
            id,
            operations: [initialize, halt, step, output],
        }))
    }

    fn kinds(&self) -> impl Iterator<Item = Option<Id>> {
        self.parameters.iter().map(|(_, kind)| Some(*kind))
    }

    fn check_inputs(&self, kinds: impl Iterator<Item = Option<Id>>) -> Result<()> {
        ensure!(kinds.eq(self.kinds()), Incompatible);
        Ok(())
    }

    pub fn bind(
        names: Vec<String>,
        links: &mut Bindings<'_>,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<Self> {
        ensure!(
            names.len() <= engine.grants.limits.arity
                && (!names.is_empty() || links.contains("result-type")),
            Invalid
        );
        let mut parameters = Vec::with_capacity(names.len());
        for name in names {
            ensure!(label(&name), Invalid);
            let kind = links.named("parameter", &name)?;
            engine.definition(kind, depth)?.data_type()?;
            parameters.push((name, kind));
        }
        let output = links.optional("result-type")?;
        if let Some(kind) = output {
            engine.definition(kind, depth)?.data_type()?;
        }
        Ok(Self {
            parameters,
            output,
            predicate: None,
        })
    }

    pub fn parameters_for(&self, expected: Option<Id>) -> Result<&[(String, Id)]> {
        ensure!(self.output == expected, Incompatible);
        Ok(&self.parameters)
    }

    pub fn program(self, code: Code) -> Type {
        Type::Program(Rc::new(Program {
            signature: self,
            code,
        }))
    }
}

impl Body {
    fn observations(&self) -> impl Iterator<Item = &Test> {
        self.steps.iter().filter_map(|op| match op {
            Observe(test) => Some(test.as_ref()),
            _ => None,
        })
    }

    pub(super) fn relation_roles(&self) -> impl Iterator<Item = &str> {
        self.observations()
            .flat_map(|test| match test {
                Test::Related { from, to } => Some([from.as_str(), to.as_str()]),
                _ => None,
            })
            .flatten()
    }

    /// Keep a single description of which instructions actually read records
    /// for binding, scoped notices, impact and review of signed arguments.
    pub(super) fn observation_roles(&self, arity: usize) -> Result<ObservationRoles> {
        let mut fields = Test::validate(self.observations(), arity, &self.recorded)?;
        fields.extend(self.steps.iter().filter_map(|step| match step {
            Read(input) => input.field_operand(),
            _ => None,
        }));
        ensure!(
            self.recorded.len() <= arity
                && self
                    .recorded
                    .iter()
                    .all(|role| fields.contains(role.as_str())),
            Invalid
        );
        let mut roles = ObservationRoles::default();
        for step in &self.steps {
            match step {
                Read(input) => fields.extend(input.occurrence()),
                Ranges(input) => {
                    roles.ranges.insert(input.role.clone());
                    fields.insert(&input.role);
                }
                _ => {}
            }
        }
        roles.records.extend(fields.into_iter().map(str::to_owned));
        ensure!(
            self.unmeasured.len() <= arity
                && self.unmeasured.iter().all(|role| {
                    roles.auxiliary(role) && !matches!(role.as_str(), "plan" | "release")
                }),
            Invalid
        );
        roles.unmeasured.clone_from(&self.unmeasured);
        Ok(roles)
    }

    pub fn bind(
        self,
        links: &mut Bindings<'_>,
        method: bool,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<Type> {
        let limits = engine.grants.limits;
        ensure!(
            (1..=limits.program_steps).contains(&self.steps.len())
                && self.requires.len() <= limits.program_steps
                && self.parameters.len() <= limits.arity
                && method == links.contains("result-type"),
            Invalid
        );
        let observations = if let Some(name) = &self.predicate {
            ensure!(
                !method && label(name) && self.parameters.is_empty(),
                Invalid
            );
            self.observation_roles(limits.arity)?
        } else {
            ensure!(
                self.recorded.is_empty() && self.unmeasured.is_empty(),
                Invalid
            );
            ObservationRoles::default()
        };
        let Self {
            predicate,
            parameters,
            mut steps,
            requires,
            recorded,
            ..
        } = self;
        // A step can use only earlier results. Resolve all references, including
        // those in unselected arms, before executing the first instruction.
        let mut used = Vec::with_capacity(steps.len());
        let mut positions = parameters
            .iter()
            .enumerate()
            .map(|(i, name)| (name.as_str(), (i, false)))
            .collect::<BTreeMap<_, _>>();
        ensure!(positions.len() == parameters.len(), Invalid);
        let mut score = None;
        let mut predicate = predicate.map(|name| Predicate::new(name, recorded, observations));
        for (index, op) in steps.iter_mut().enumerate() {
            let mut mark = |i: &usize| -> Result<()> {
                ensure!(Some(*i) != score, Invalid);
                *used.get_mut(*i).context(Invalid)? = true;
                Ok(())
            };
            let current = predicate.as_deref_mut();
            match op {
                Input { name, position } => {
                    let (i, used) = positions.get_mut(name.as_str()).context(Invalid)?;
                    *used = true;
                    *position = *i;
                }
                Observe(_) => ensure!(current.is_some(), Invalid),
                Read(input) => input.bind(links, current.context(Invalid)?, engine, depth)?,
                Ranges(input) => {
                    input.bind(links, current.context(Invalid)?, engine, depth)?;
                    input.args.iter().try_for_each(&mut mark)?;
                }
                Score { input } => {
                    ensure!(current.is_some() && score.is_none(), Invalid);
                    mark(input)?;
                    score = Some(index);
                }
                Decide {
                    when: condition,
                    support: yes,
                    refute: no,
                }
                | Choose { condition, yes, no } => {
                    mark(condition)?;
                    mark(yes)?;
                    mark(no)?;
                }
                Open { condition, yes, no } => {
                    ensure!(
                        current.is_some() && label(yes) && no.as_deref().is_none_or(label),
                        Invalid
                    );
                    mark(condition)?;
                }
                Constant { .. } | Symbol { .. } => {}
                Field { record, .. } => mark(record)?,
                At { sequence, .. } | Length { sequence } => mark(sequence)?,
                IsInteger { input } | Not { input } => mark(input)?,
                Add(pair) | Subtract(pair) | Multiply(pair) | Divide(pair) | Equal(pair)
                | Greater(pair) | And(pair) | Or(pair) => {
                    mark(&pair.left)?;
                    mark(&pair.right)?;
                }
                Call { args } => {
                    ensure!(args.len() <= limits.arity, Invalid);
                    args.iter().try_for_each(mark)?;
                }
                Fold {
                    sequence,
                    initial,
                    aligned,
                    args,
                } => {
                    ensure!(
                        args.len() <= limits.arity
                            && (aligned.is_empty()
                                || 2 + aligned.len() + args.len() <= limits.arity),
                        Invalid
                    );
                    args.iter().chain(aligned.iter()).try_for_each(&mut mark)?;
                    mark(sequence)?;
                    mark(initial)?;
                }
            }
            // The score is a separate output. It supplies no operand or premise.
            used.push(matches!(op, Score { .. }));
        }
        for &i in &requires {
            ensure!(Some(i) != score, Invalid);
            *used.get_mut(i).context(Invalid)? = true;
        }
        used.pop();
        ensure!(
            used.into_iter().all(|used| used) && positions.values().all(|(_, used)| *used),
            Invalid
        );
        let signature = if predicate.is_some() {
            Signature {
                predicate,
                ..Signature::default()
            }
        } else {
            Signature::bind(parameters, links, engine, depth)?
        };
        // Indexed definitions are requested only after the signature, in
        // instruction order. Keep the resolved ID beside its instruction.
        let mut bound = Vec::with_capacity(steps.len());
        for (index, op) in steps.into_iter().enumerate() {
            let role = match &op {
                Observe(test) if matches!(test.as_ref(), Test::Related { .. }) => Some("relation"),
                Constant { .. } => Some("unit"),
                Symbol { .. } => Some("vocabulary"),
                Call { .. } | Fold { .. } => Some("function"),
                Read(_) | Ranges(_) | Length { .. } | Multiply(_) | Divide(_) => {
                    Some("result-kind")
                }
                _ => None,
            };
            let reference = if let Some(role) = role {
                let id = links.named(role, &index.to_string())?;
                // Validate declared roles even inside an uncalled import. Only
                // checks that depend on register values wait for execution.
                if let Call { args } | Fold { args, .. } = &op {
                    let function = engine.inspect_import(id, depth)?.function()?;
                    let extra = if let Fold { aligned, .. } = &op {
                        ensure!(function.signature.output.is_some(), Incompatible);
                        2 + aligned.len()
                    } else {
                        0
                    };
                    ensure!(
                        function.signature.parameters.len() == args.len() + extra,
                        Incompatible
                    );
                } else {
                    let kind = engine.definition(id, depth)?;
                    match &op {
                        Constant { .. } => {
                            kind.unit()?;
                        }
                        Symbol { term } => kind.check_symbol(term)?,
                        Length { .. } => engine.dimensionless(id)?,
                        Multiply(_) | Divide(_) => {
                            ensure!(kind.scalar()?.1.is_none(), Incompatible)
                        }
                        Ranges(_) => {
                            kind.item()?;
                        }
                        Observe(_) => ensure!(matches!(kind, Type::Relation(_)), Incompatible),
                        _ => {}
                    }
                }
                Some(id)
            } else {
                None
            };
            bound.push((op, reference));
        }
        Ok(signature.program(Code::Steps(Instructions {
            steps: bound,
            requires,
        })))
    }
}

impl Engine<'_> {
    pub(super) fn parameter(&mut self, id: Id, kind: Id, depth: usize) -> Result<Value> {
        let value = self.data(id, depth)?;
        ensure!(self.datum_kind(id, &value)? == kind, Incompatible);
        Ok(value)
    }

    /// Bind each parameter once in signature order. Only an argument can
    /// supply the proposition itself, and only under its exact target ID.
    pub(super) fn apply_bound(
        &mut self,
        program: &Program,
        mut inputs: Named<'_>,
        mut claim: Option<(Id, Named<'_>)>,
        depth: usize,
    ) -> Result<Value> {
        let mut args = Vec::with_capacity(program.signature.parameters.len());
        for (name, kind) in &program.signature.parameters {
            if let Some((target, fields)) = &mut claim
                && let Some(id) = fields.remove(name.as_str())
            {
                ensure!(id == *target, Invalid);
                let value = match self.target.formal_goal()? {
                    Some(goal) => self.json_input(
                        *kind,
                        BTreeMap::from([
                            ("predicate", &self.target.fields["predicate"]),
                            (goal.name, goal.value),
                        ]),
                    )?,
                    None => self.json_input(*kind, &self.target.fields)?,
                };
                args.push(value);
            } else {
                let id = inputs.remove(name.as_str()).context(Invalid)?;
                args.push(self.parameter(id, *kind, depth + 1)?);
            }
        }
        ensure!(
            inputs.is_empty() && claim.is_none_or(|(_, fields)| fields.is_empty()),
            Invalid
        );
        self.run_bound(program, &args, depth)
    }

    /// Only after checking all parameter types, including pending data,
    /// can an unknown input defer the body.
    pub(super) fn run_bound(
        &mut self,
        program: &Program,
        args: &[Value],
        depth: usize,
    ) -> Result<Value> {
        if args.contains(&Value::Unknown) {
            return Ok(Value::Unknown);
        }
        self.run(program, args, depth, None)
    }

    pub(super) fn call(&mut self, id: Id, inputs: &[Value], depth: usize) -> Result<Value> {
        let program = self.function(id, depth)?;
        self.run(&program, inputs, depth, None)
    }

    pub(super) fn run(
        &mut self,
        p: &Program,
        args: &[Value],
        depth: usize,
        mut evidence: Option<&mut Evidence<'_>>,
    ) -> Result<Value> {
        // Only the entry point has access to assessment evidence.
        ensure!(
            p.signature.predicate.is_some() == evidence.is_some(),
            Incompatible
        );
        p.signature.check_inputs(args.iter().map(Value::kind))?;
        let result = match &p.code {
            Code::Wasm(module) => module.evaluate(self, args, p.signature.output, depth)?,
            Code::Cases { id, clauses } => Clause::evaluate(clauses, *id, self, args, depth)?,
            Code::Machine { id, operations } => {
                let [initialize, halt, step, output] = *operations;
                let limit = *self
                    .grants
                    .machines
                    .get(id)
                    .context(UnapprovedMachine(*id))?;
                self.trace
                    .machines
                    .entry(*id)
                    .or_insert(super::MachineUse {
                        limit,
                        calls: 0,
                        transitions: 0,
                    })
                    .calls += 1;
                let mut state = self.call(initialize, args, depth + 1)?;
                loop {
                    if state == Value::Unknown {
                        break Value::Unknown;
                    }
                    let input = std::slice::from_ref(&state);
                    match self.call(halt, input, depth + 1)? {
                        Value::Unknown => break Value::Unknown,
                        Value::Truth { value: true } => {
                            break self.call(output, input, depth + 1)?;
                        }
                        _ => {}
                    }
                    // Recursive invocations share the policy's transition allowance.
                    let usage = self
                        .trace
                        .machines
                        .get_mut(id)
                        .context(UnapprovedMachine(*id))?;
                    ensure!(usage.transitions < usage.limit, MachineLimit(*id));
                    usage.transitions += 1;
                    state = self.call(step, input, depth + 1)?;
                }
            }
            Code::Steps(Instructions { steps, requires }) => {
                // Nested calls take a different buffer. Sibling calls can share storage.
                let mut registers = std::mem::take(&mut self.registers);
                registers.reserve(steps.len());
                for (op, reference) in steps {
                    self.charge(depth)?;
                    let value = self.execute(
                        op,
                        *reference,
                        args,
                        &registers,
                        depth,
                        evidence.as_deref_mut(),
                    )?;
                    registers.push(value);
                }
                // Check every type before returning an unmet prerequisite.
                let mut pending = false;
                let mut unmet = false;
                for &i in requires {
                    match registers[i].condition()? {
                        Some(true) => {}
                        Some(false) => unmet = true,
                        None => pending = true,
                    }
                }
                ensure!(!unmet, Prerequisite);
                if pending
                    && let Some(evidence) = evidence
                    && evidence.score.is_some()
                {
                    evidence.score(None);
                }
                let last = registers.pop().context(Invalid)?;
                registers.clear();
                self.registers = registers;
                ensure!(last.kind() == p.signature.output, Incompatible);
                match last {
                    Known(value) if !pending => value,
                    _ => Value::Unknown,
                }
            }
        };
        ensure!(
            result == Value::Unknown || result.kind() == p.signature.output,
            Incompatible
        );
        Ok(result)
    }

    fn execute(
        &mut self,
        op: &Op,
        reference: Option<Id>,
        inputs: &[Value],
        registers: &[Register],
        depth: usize,
        evidence: Option<&mut Evidence<'_>>,
    ) -> Result<Register> {
        // Flow validation has already ruled out forward or absent operands.
        let pair = |b: &Binary| (&registers[b.left], &registers[b.right]);
        let value = match op {
            Read(source) => {
                evidence
                    .context(Invalid)?
                    .read(self, source, reference.context(Invalid)?)?
            }
            Ranges(spec) => {
                let args = spec
                    .args
                    .iter()
                    .map(|&i| match &registers[i] {
                        Known(value) => Ok(value.clone()),
                        Pending(_) => Err(Prerequisite),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                evidence
                    .context(Invalid)?
                    .ranges(self, spec, reference.context(Invalid)?, args)?
            }
            Score { input } => {
                let outcome = registers[*input].condition()?;
                evidence.context(Invalid)?.score(outcome);
                return Ok(Pending(None));
            }
            Decide {
                when,
                support,
                refute,
            } => {
                let sides = (
                    registers[*when].condition()?,
                    registers[*support].condition()?,
                    registers[*refute].condition()?,
                );
                return Ok(Register::truth(match sides {
                    (Some(true), Some(true), Some(false)) => Some(true),
                    (Some(true), Some(false), Some(true)) => Some(false),
                    _ => None,
                }));
            }
            Observe(test) => {
                return Ok(Register::truth(
                    evidence.context(Invalid)?.inspect(test, reference, self)?,
                ));
            }
            Open { condition, yes, no } => {
                let code = match registers[*condition].condition()? {
                    Some(true) => Some(yes),
                    Some(false) => no.as_ref(),
                    None => return Ok(Pending(None)),
                };
                if let Some(code) = code {
                    evidence
                        .context(Invalid)?
                        .receipt
                        .open_named(code, &[], code);
                    return Ok(Pending(None));
                }
                Value::Truth { value: true }
            }
            Input { position, .. } => inputs[*position].clone(),
            Constant { value } => self.normalize(reference.context(Invalid)?, *value, depth + 1)?,
            Symbol { term } => self.symbol(reference.context(Invalid)?, term)?,
            Field { record, name } => {
                let record = &registers[*record];
                let Known(value) = record else {
                    let Type::Structure(fields) =
                        &self.types[&record.kind().context(Incompatible)?]
                    else {
                        bail!(Incompatible)
                    };
                    return Ok(Pending(Some(*fields.get(name).context(Invalid)?)));
                };
                let super::Members::Fields(fields) = self.group(value)? else {
                    bail!(Incompatible)
                };
                let pos = fields
                    .binary_search_by_key(&name.as_str(), |&(key, _)| key)
                    .ok()
                    .context(Invalid)?;
                fields[pos].1.clone()
            }
            At { sequence, index } => {
                let sequence = &registers[*sequence];
                let Known(value) = sequence else {
                    return Ok(Pending(Some(self.item_kind(sequence)?)));
                };
                let items = self.sequence(value)?;
                items.get(*index).context(Invalid)?.clone()
            }
            Length { sequence } => {
                let quantity = reference.context(Invalid)?;
                let seq = &registers[*sequence];
                self.item_kind(seq)?;
                let Known(value) = seq else {
                    return Ok(Pending(Some(quantity)));
                };
                Value::normalized(
                    quantity,
                    Fraction::integer(self.sequence(value)?.len() as i128),
                )
            }
            Add(b) | Subtract(b) | Multiply(b) | Divide(b) => {
                let (l, r) = pair(b);
                return self.arithmetic(op, l, r, reference);
            }
            Equal(b) | Greater(b) => {
                let (l, r) = pair(b);
                ensure!(l.kind() == r.kind(), Incompatible);
                let greater = matches!(op, Greater(_));
                if greater {
                    self.types[&l.kind().context(Incompatible)?].scalar()?;
                } else if let Some(kind) = l.kind() {
                    ensure!(
                        !matches!(&self.types[&kind], Type::Structure(_) | Type::Sequence(_)),
                        Incompatible
                    );
                }
                let (Known(l), Known(r)) = (l, r) else {
                    return Ok(Pending(None));
                };
                Value::Truth {
                    value: if greater {
                        l.number()?.1 > r.number()?.1
                    } else {
                        self.same(l, r)?
                    },
                }
            }
            And(b) | Or(b) => {
                let (l, r) = pair(b);
                let pair = l.condition()?.zip(r.condition()?);
                return Ok(Register::truth(
                    pair.map(|(x, y)| if matches!(op, And(_)) { x && y } else { x || y }),
                ));
            }
            IsInteger { input } => {
                let v = &registers[*input];
                self.types[&v.kind().context(Incompatible)?].scalar()?;
                let Known(v) = v else {
                    return Ok(Pending(None));
                };
                let [_, d] = v.number()?.1.into();
                Value::Truth { value: d == 1 }
            }
            Not { input } => {
                return Ok(Register::truth(registers[*input].condition()?.map(|x| !x)));
            }
            Choose { condition, yes, no } => {
                let (a, b) = (&registers[*yes], &registers[*no]);
                ensure!(a.kind() == b.kind(), Incompatible);
                return Ok(match registers[*condition].condition()? {
                    Some(true) => a.clone(),
                    Some(false) => b.clone(),
                    None => Pending(a.kind()),
                });
            }
            Call { args } | Fold { args, .. } => {
                let function = reference.context(Invalid)?;
                let extras = args.iter().map(|&i| &registers[i]);
                let mut columns = Vec::new();
                let mut prefix = Vec::new();
                let mut pending = extras.clone().any(|arg| matches!(arg, Pending(_)));
                let initial = if let Fold {
                    sequence,
                    initial,
                    aligned,
                    ..
                } = op
                {
                    let state = &registers[*initial];
                    pending |= matches!(state, Pending(_));
                    prefix.push(state.kind());
                    for &index in std::iter::once(sequence).chain(aligned) {
                        let group = &registers[index];
                        prefix.push(Some(self.item_kind(group)?));
                        match group {
                            Known(value) => columns.push(self.sequence(value)?),
                            Pending(_) => pending = true,
                        }
                    }
                    ensure!(
                        columns.iter().all(|c| c.len() == columns[0].len()),
                        Incompatible
                    );
                    Some(state)
                } else {
                    None
                };
                if pending || columns.first().is_some_and(|c| c.is_empty()) {
                    // Neither case executes the body. An empty fold needs only the
                    // already bound signature. A pending call requests it as usual.
                    let definition = if pending {
                        self.inspect_import(function, depth + 1)?
                    } else {
                        self.types[&function].clone()
                    };
                    let p = definition.function()?;
                    p.signature
                        .check_inputs(prefix.into_iter().chain(extras.map(Register::kind)))?;
                    if let Some(state) = initial {
                        ensure!(p.signature.output == state.kind(), Incompatible);
                        if !pending {
                            return Ok(state.clone());
                        }
                    }
                    return Ok(Pending(p.signature.output));
                }
                let mut params = vec![Value::Unknown; prefix.len()];
                for arg in extras {
                    let Known(value) = arg else {
                        bail!(Incompatible)
                    };
                    params.push(value.clone());
                }
                if let Some(Known(state)) = initial {
                    params[0] = state.clone();
                    for index in 0..columns[0].len() {
                        for (arg, column) in params[1..].iter_mut().zip(&columns) {
                            *arg = column[index].clone();
                        }
                        let next = self.call(function, &params, depth + 1)?;
                        if next == Value::Unknown {
                            let output = self.types[&function].clone().function()?.signature.output;
                            ensure!(output == state.kind(), Incompatible);
                            return Ok(Pending(output));
                        }
                        ensure!(next.kind() == state.kind(), Incompatible);
                        params[0] = next;
                    }
                    params.swap_remove(0)
                } else {
                    let result = self.call(function, &params, depth + 1)?;
                    if result == Value::Unknown {
                        return Ok(Pending(
                            self.types[&function].clone().function()?.signature.output,
                        ));
                    }
                    result
                }
            }
        };
        // A called predicate can itself return an unknown observation.
        // Preserve the same three-valued logic as an inline observation.
        Ok(match value {
            Value::Unknown => Pending(None),
            other => Known(other),
        })
    }

    fn item_kind(&self, sequence: &Register) -> Result<Id> {
        self.types[&sequence.kind().context(Incompatible)?].item()
    }

    pub(super) fn group(&self, value: &Value) -> Result<&super::Members<'_>> {
        let Value::Group { record, schema } = value else {
            bail!(Incompatible)
        };
        self.groups.get(&(*schema, *record)).context(Invalid)
    }

    fn sequence(&self, value: &Value) -> Result<Rc<Vec<Value>>> {
        let super::Members::Items(items) = self.group(value)? else {
            bail!(Incompatible)
        };
        Ok(items.clone())
    }

    fn arithmetic(
        &self,
        op: &Op,
        left: &Register,
        right: &Register,
        output: Option<Id>,
    ) -> Result<Register> {
        let a = left.kind().context(Incompatible)?;
        let b = right.kind().context(Incompatible)?;
        let (dim_a, delta_a) = self.types[&a].scalar()?;
        let (dim_b, delta_b) = self.types[&b].scalar()?;
        let quantity = match op {
            Add(_) | Subtract(_) => {
                let sub = matches!(op, Subtract(_));
                match (delta_a, delta_b) {
                    (None, None) if a == b => a,
                    (Some(d), None) if b == d => a,
                    (None, Some(d)) if a == d && !sub => b,
                    (Some(d), Some(_)) if a == b && sub => d,
                    _ => bail!(Incompatible),
                }
            }
            Multiply(_) | Divide(_) => {
                let kind = output.context(Invalid)?;
                let (dim, delta) = self.types[&kind].scalar()?;
                ensure!(
                    delta_a.is_none() && delta_b.is_none() && delta.is_none(),
                    Incompatible
                );
                let divide = matches!(op, Divide(_));
                let mut expected = dim_a.as_ref().clone();
                expected.add(dim_b, if divide { -1 } else { 1 })?;
                ensure!(&expected == dim.as_ref(), Incompatible);
                kind
            }
            _ => bail!(Invalid),
        };
        let (Known(left), Known(right)) = (left, right) else {
            if matches!(op, Divide(_))
                && let Known(divisor) = right
            {
                ensure!(divisor.number()?.1 != Fraction::ZERO, Arithmetic);
            }
            return Ok(Pending(Some(quantity)));
        };
        let (x, y) = (left.number()?.1, right.number()?.1);
        let value = match op {
            Add(_) | Subtract(_) => x.plus(y, matches!(op, Subtract(_)))?,
            _ => x.product(y, matches!(op, Divide(_)))?,
        };
        Ok(Known(Value::normalized(quantity, value)))
    }
}
