//! Programs, recursive evaluators and machines share a typed call boundary.
//! Calls resolve through explicit bindings and cannot invoke host code.
use super::{
    Engine, Fraction,
    Problem::*,
    Value, check_record, check_type,
    definition::{Bindings, Named, Type, label},
    evaluator::Clause,
    evidence::{Evidence, ObservationRoles, Predicate, Ranges, RecordInput, Test},
};
use crate::prelude::*;
use std::rc::Rc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Body {
    predicate: Option<String>,
    parameters: Vec<String>,
    steps: Vec<Op>,
    #[serde(default)]
    requires: Vec<usize>,
    #[serde(default, deserialize_with = "unique_json::set")]
    recorded: BTreeSet<String>,
    #[serde(default, deserialize_with = "unique_json::set")]
    unmeasured: BTreeSet<String>,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
struct Binary {
    left: usize,
    right: usize,
}

vocabulary! {
    enum Op, "op", INSTRUCTIONS;
    "observe" => Observe(Box<Test>),
    "read" => Read(Box<RecordInput>),
    "ranges" => Ranges(Box<Ranges>),
    "score" => Score { input: usize },
    "decide" => Decide { when: usize, support: usize, refute: usize },
    "open" => Open { condition: usize, yes: String, no: Option<String> },
    "input" => Input {
        name: String,
        #[serde(skip)]
        position: usize,
    },
    "constant" => Constant {
        #[serde(deserialize_with = "Fraction::buffered")]
        value: Fraction,
    },
    "symbol" => Symbol { term: String },
    "field" => Field { record: usize, name: String },
    "at" => At { sequence: usize, index: usize },
    "length" => Length { sequence: usize },
    "add" => Add(Binary),
    "subtract" => Subtract(Binary),
    "multiply" => Multiply(Binary),
    "divide" => Divide(Binary),
    "equal" => Equal(Binary),
    "greater" => Greater(Binary),
    "and" => And(Binary),
    "or" => Or(Binary),
    "is_integer" => IsInteger { input: usize },
    "not" => Not { input: usize },
    "choose" => Choose { condition: usize, yes: usize, no: usize },
    "call" => Call { args: Vec<usize> },
    "fold" => Fold(FoldArgs),
}
use Op::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FoldArgs {
    sequence: usize,
    initial: usize,
    #[serde(default)]
    aligned: Vec<usize>,
    #[serde(default)]
    args: Vec<usize>,
}

impl FoldArgs {
    fn columns(&self) -> impl Iterator<Item = &usize> {
        std::iter::once(&self.sequence).chain(&self.aligned)
    }
}

pub(crate) const MACHINE_OPERATIONS: [&str; 4] = ["initialize", "halt", "step", "output"];

impl Value {
    pub(super) fn decision(test: Option<bool>) -> Self {
        test.map_or(Self::Unknown, |value| Self::Truth { value })
    }

    fn condition(&self) -> Result<Option<bool>> {
        (*self != Self::Unknown).then(|| self.truth()).transpose()
    }
}

/// A register has a fixed type even if execution produces no value. Only a
/// bound program can supply these operations. No host code comes from records.
struct Frame<'a, 'b> {
    inputs: &'a [Value],
    values: &'a [Value],
    depth: usize,
    evidence: Option<&'a mut Evidence<'b>>,
}

type Operation = dyn Fn(&mut Engine<'_>, Frame<'_, '_>) -> Result<Value>;
pub(super) struct Step {
    output: Option<Id>,
    run: Box<Operation>,
}

impl Step {
    fn new(
        output: Option<Id>,
        run: impl Fn(&mut Engine<'_>, Frame<'_, '_>) -> Result<Value> + 'static,
    ) -> Self {
        Self {
            output,
            run: Box::new(run),
        }
    }

    /// A shape error belongs to the original metered instruction, even if a
    /// caller only inspects the signature and never executes this function.
    fn checked(resolve: impl FnOnce() -> Result<Self>) -> Result<Self> {
        match resolve() {
            Ok(step) => Ok(step),
            Err(error) => {
                let reason = error.downcast::<super::Problem>()?;
                Ok(Self::new(None, move |_, _| Err(reason.into())))
            }
        }
    }

    fn requiring(self, compatible: bool) -> Self {
        if compatible {
            self
        } else {
            Self::new(None, |_, _| bail!(Incompatible))
        }
    }

    fn member(group: usize, index: usize, kind: Id) -> Self {
        Self::new(Some(kind), move |engine, frame| {
            let item = &frame.values[group];
            if *item == Value::Unknown {
                return Ok(Value::Unknown);
            }
            engine.group(item)?.get(index).cloned().context(Invalid)
        })
    }
}

pub(super) struct Program {
    pub id: Id,
    pub signature: Signature,
    code: Code,
}

pub(super) enum Code {
    Wasm(super::portable::Module),
    Steps {
        steps: Vec<Step>,
        requires: Vec<usize>,
    },
    Cases(Vec<Clause>),
    Machine([Rc<Program>; 4]),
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
        let [init, halt, step, output] = [init?, halt?, step?, output?];
        let init = engine.import_function(init, depth)?;
        let state = init.signature.output.context(Incompatible)?;
        init.signature.check_inputs(self.kinds())?;
        let mut unary = |id, output| -> Result<_> {
            let program = engine.import_function(id, depth)?;
            check_type(program.signature.unary(output)? == state)?;
            Ok(program)
        };
        let ops = [
            init,
            unary(halt, None)?,
            unary(step, Some(state))?,
            unary(output, self.output)?,
        ];
        Ok(self.program(id, Code::Machine(ops)))
    }

    fn kinds(&self) -> impl Iterator<Item = Option<Id>> {
        self.parameters.iter().map(|(_, kind)| Some(*kind))
    }

    fn check_inputs(&self, kinds: impl Iterator<Item = Option<Id>>) -> Result<()> {
        check_type(kinds.eq(self.kinds()))
    }

    pub fn bind(
        names: Vec<String>,
        links: &mut Bindings<'_>,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<Self> {
        check_record(
            engine.meter.arity.permits(names.len())
                && (!names.is_empty() || links.contains("result-type")),
        )?;
        let mut parameters = Vec::with_capacity(names.len());
        for name in names {
            let kind = links.named("parameter", &name)?;
            parameters.push(engine.slot(name, kind, depth)?);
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
        check_type(self.output == expected)?;
        Ok(&self.parameters)
    }

    pub fn unary(&self, output: Option<Id>) -> Result<Id> {
        let [(_, input)] = self.parameters_for(output)? else {
            bail!(Incompatible)
        };
        Ok(*input)
    }

    pub fn program(self, id: Id, code: Code) -> Type {
        Type::Program(Rc::new(Program {
            id,
            signature: self,
            code,
        }))
    }
}

impl Body {
    pub(super) fn extend_relation_roles(self, roles: &mut BTreeSet<String>) {
        for step in self.steps {
            if let Observe(test) = step
                && let Test::Related { from, to } = *test
            {
                roles.extend([from, to]);
            }
        }
    }

    /// Keep a single description of which instructions actually read records
    /// for binding, scoped notices, impact and review of signed arguments.
    pub(super) fn take_roles(
        &mut self,
        arity: &super::policy::Ceiling,
    ) -> Result<ObservationRoles> {
        let mut roles = ObservationRoles {
            recorded: std::mem::take(&mut self.recorded),
            unmeasured: std::mem::take(&mut self.unmeasured),
            ..ObservationRoles::default()
        };
        check_record(arity.permits(roles.recorded.len().max(roles.unmeasured.len())))?;
        // A distinctness guard needs an actual field read in the same rule.
        let mut reads = BTreeSet::new();
        let mut required = BTreeSet::new();
        for step in &self.steps {
            reads.extend(match step {
                Read(input) => input.field_operand(&mut roles)?,
                Observe(test) => test.field_operand(arity, &roles.recorded, &mut required)?,
                Ranges(input) => {
                    roles.ranges.insert(input.role.clone());
                    roles.records.insert(input.role.clone());
                    None
                }
                _ => None,
            });
        }
        check_record(
            required.is_subset(&reads) && roles.recorded.iter().all(|r| reads.contains(r)),
        )?;
        roles.records.extend(reads.into_iter().cloned());
        check_record(
            roles
                .unmeasured
                .iter()
                .all(|role| roles.auxiliary(role) && !matches!(role.as_str(), "plan" | "release")),
        )?;
        Ok(roles)
    }

    pub fn bind(
        mut self,
        id: Id,
        links: &mut Bindings<'_>,
        method: bool,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<Type> {
        check_record(
            !self.steps.is_empty()
                && engine
                    .meter
                    .program_steps
                    .permits(self.steps.len().max(self.requires.len()))
                && engine.meter.arity.permits(self.parameters.len())
                && method == links.contains("result-type"),
        )?;
        let mut predicate = if let Some(name) = self.predicate.take() {
            check_record(!method && label(&name) && self.parameters.is_empty())?;
            Some(Box::new(Predicate {
                name,
                observations: self.take_roles(&engine.meter.arity)?,
                ..Predicate::default()
            }))
        } else {
            check_record(self.recorded.is_empty() && self.unmeasured.is_empty())?;
            None
        };
        let Self {
            parameters,
            mut steps,
            requires,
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
        check_record(positions.len() == parameters.len())?;
        let mut score = None;
        for (index, op) in steps.iter_mut().enumerate() {
            let mut mark = |i: &usize| -> Result<()> {
                check_record(Some(*i) != score)?;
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
                Observe(_) => check_record(current.is_some())?,
                Read(input) => input.bind(links, current.context(Invalid)?, engine, depth)?,
                Ranges(input) => {
                    input.bind(links, current.context(Invalid)?, engine, depth)?;
                    input.args.iter().try_for_each(&mut mark)?;
                }
                Score { input } => {
                    check_record(current.is_some() && score.is_none())?;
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
                    check_record(
                        current.is_some() && label(yes) && no.as_deref().is_none_or(label),
                    )?;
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
                    check_record(engine.meter.arity.permits(args.len()))?;
                    args.iter().try_for_each(mark)?;
                }
                Fold(fold) => {
                    let arity = &engine.meter.arity;
                    let count = fold.args.len();
                    check_record(
                        arity.permits(count)
                            && (fold.aligned.is_empty()
                                || arity.permits(2 + fold.aligned.len() + count)),
                    )?;
                    fold.args
                        .iter()
                        .chain(fold.columns())
                        .try_for_each(&mut mark)?;
                    mark(&fold.initial)?;
                }
            }
            // The score is a separate output. It supplies no operand or premise.
            used.push(matches!(op, Score { .. }));
        }
        for &i in &requires {
            check_record(Some(i) != score)?;
            *used.get_mut(i).context(Invalid)? = true;
        }
        used.pop();
        check_record(
            used.into_iter().all(|used| used) && positions.values().all(|(_, used)| *used),
        )?;
        let signature = if predicate.is_some() {
            Signature {
                predicate,
                ..Signature::default()
            }
        } else {
            Signature::bind(parameters, links, engine, depth)?
        };
        // Preserve the request order of linked definitions, even when an
        // earlier register would fail its type check on execution.
        let mut code = Vec::with_capacity(steps.len());
        for op in steps {
            code.push(engine.resolve_step(op, &code, &signature, links, depth)?);
        }
        Ok(signature.program(
            id,
            Code::Steps {
                steps: code,
                requires,
            },
        ))
    }
}

impl Engine<'_> {
    pub(super) fn import_function(&mut self, id: Id, depth: usize) -> Result<Rc<Program>> {
        self.inspect_import(id, depth)?.function()
    }

    pub(super) fn parameter(&mut self, id: Id, kind: Id, depth: usize) -> Result<Value> {
        let value = self.data(id, depth)?;
        check_type(self.datum_kind(id, &value)? == kind)?;
        Ok(value)
    }

    /// Bind each parameter once in signature order. Only an argument can
    /// supply the proposition itself, and only under its exact target ID.
    pub(super) fn bind_arguments(
        &mut self,
        program: &Program,
        mut inputs: Named<'_>,
        mut claim: Option<(Id, Named<'_>)>,
        depth: usize,
    ) -> Result<Vec<Value>> {
        let mut args = Vec::with_capacity(program.signature.parameters.len());
        for (name, kind) in &program.signature.parameters {
            if let Some((target, fields)) = &mut claim
                && let Some(id) = fields.remove(name.as_str())
            {
                check_record(id == *target)?;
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
        check_record(inputs.is_empty() && claim.is_none_or(|(_, fields)| fields.is_empty()))?;
        Ok(args)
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

    /// A resolved call still incurs its definition request, including the
    /// depth, budget and admission checks of a first use after inspection.
    pub(super) fn invoke(
        &mut self,
        program: &Program,
        inputs: &[Value],
        depth: usize,
    ) -> Result<Value> {
        self.request_definition(program.id, depth, false)?;
        self.run(program, inputs, depth, None)
    }

    pub(super) fn run(
        &mut self,
        p: &Program,
        args: &[Value],
        depth: usize,
        mut evidence: Option<&mut Evidence<'_>>,
    ) -> Result<Value> {
        // Only the entry point has access to assessment evidence.
        check_type(p.signature.predicate.is_some() == evidence.is_some())?;
        p.signature.check_inputs(args.iter().map(Value::kind))?;
        let result = match &p.code {
            Code::Wasm(module) => module.evaluate(self, args, p.signature.output, depth)?,
            Code::Cases(clauses) => Clause::evaluate(clauses, p, self, args, depth)?,
            Code::Machine([initialize, halt, step, output]) => {
                let id = &p.id;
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
                let mut state = self.invoke(initialize, args, depth + 1)?;
                loop {
                    if state == Value::Unknown {
                        break Value::Unknown;
                    }
                    let input = std::slice::from_ref(&state);
                    match self.invoke(halt, input, depth + 1)? {
                        Value::Unknown => break Value::Unknown,
                        Value::Truth { value: true } => {
                            break self.invoke(output, input, depth + 1)?;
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
                    state = self.invoke(step, input, depth + 1)?;
                }
            }
            Code::Steps { steps, requires } => {
                // Nested calls take a different buffer. Sibling calls can share storage.
                let mut registers = std::mem::take(&mut self.registers);
                registers.reserve(steps.len());
                for step in steps {
                    self.charge(depth)?;
                    let frame = Frame {
                        inputs: args,
                        values: &registers,
                        depth,
                        evidence: evidence.as_deref_mut(),
                    };
                    let value = (step.run)(self, frame)?;
                    registers.push(value);
                }
                // Check every type before returning an unmet prerequisite.
                let mut pending = false;
                let mut unmet = false;
                for &i in requires {
                    check_type(steps[i].output.is_none())?;
                    let value = registers[i].condition()?;
                    pending |= value.is_none();
                    unmet |= value == Some(false);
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
                check_type(steps.last().context(Invalid)?.output == p.signature.output)?;
                if pending { Value::Unknown } else { last }
            }
        };
        check_type(result == Value::Unknown || result.kind() == p.signature.output)?;
        Ok(result)
    }

    fn resolve_step(
        &mut self,
        op: Op,
        steps: &[Step],
        signature: &Signature,
        links: &mut Bindings<'_>,
        depth: usize,
    ) -> Result<Step> {
        use Value::{Truth, Unknown};
        let kind = |i: usize| steps[i].output;
        let mut link = |role| links.named(role, &steps.len().to_string());
        let mut bind = |role| -> Result<_> {
            let id = link(role)?;
            Ok((id, self.definition(id, depth)?))
        };
        Ok(match op {
            Input { position, .. } => {
                Step::new(Some(signature.parameters[position].1), move |_, f| {
                    Ok(f.inputs[position].clone())
                })
            }
            Observe(test) => {
                let (reference, output) = match &*test {
                    Test::Related { .. } => {
                        let (id, ty) = bind("relation")?;
                        ty.relation()?;
                        (Some(id), None)
                    }
                    Test::Difference { compare: None, .. } => {
                        let (id, ty) = bind("result-kind")?;
                        (Some(id), Some(ty.unit()?.quantity))
                    }
                    _ => (None, None),
                };
                Step::new(output, move |e, f| {
                    f.evidence.context(Invalid)?.inspect(&test, reference, e)
                })
            }
            Read(input) => {
                let (schema, ty) = bind("result-kind")?;
                Step::new(Some(input.output(schema, &ty)), move |e, f| {
                    f.evidence.context(Invalid)?.read(e, &input, schema)
                })
            }
            Ranges(spec) => {
                let (id, ty) = bind("result-kind")?;
                ty.item()?;
                Step::new(Some(id), move |e, f| {
                    let args: Vec<_> = spec.args.iter().map(|&i| f.values[i].clone()).collect();
                    ensure!(!args.contains(&Unknown), Prerequisite);
                    f.evidence.context(Invalid)?.ranges(e, &spec, id, args)
                })
            }
            Score { input } => Step::new(None, move |_, f| {
                f.evidence
                    .context(Invalid)?
                    .score(f.values[input].condition()?);
                Ok(Unknown)
            })
            .requiring(kind(input).is_none()),
            Decide {
                when,
                support,
                refute,
            } => {
                let votes = [when, support, refute];
                Step::new(None, move |_, f| {
                    let [when, yes, no] = votes.map(|i| f.values[i].condition());
                    Ok(Value::decision(match (when?, yes?, no?) {
                        (Some(true), Some(a), Some(b)) if a != b => Some(a),
                        _ => None,
                    }))
                })
                .requiring(votes.iter().all(|&i| kind(i).is_none()))
            }
            Open { condition, yes, no } => Step::new(None, move |_, f| {
                let code = match f.values[condition].condition()? {
                    Some(true) => Some(&yes),
                    Some(false) => no.as_ref(),
                    None => return Ok(Unknown),
                };
                if let Some(code) = code {
                    f.evidence
                        .context(Invalid)?
                        .receipt
                        .open_named(code, &[], code);
                    Ok(Unknown)
                } else {
                    Ok(Truth { value: true })
                }
            })
            .requiring(kind(condition).is_none()),
            Constant { value } => {
                let (id, ty) = bind("unit")?;
                let unit = ty.unit()?.clone();
                Step::new(Some(unit.quantity), move |e, f| {
                    e.request_definition(id, f.depth + 1, false)?;
                    unit.normalize(value)
                })
            }
            Symbol { term } => {
                let (vocabulary, ty) = bind("vocabulary")?;
                ty.check_symbol(&term)?;
                let symbol = Value::Symbol { vocabulary, term };
                Step::new(Some(vocabulary), move |_, _| Ok(symbol.clone()))
            }
            Field { record, name } => Step::checked(|| {
                let Type::Structure(structure) =
                    &self.types[&kind(record).context(Incompatible)?]
                else {
                    bail!(Incompatible)
                };
                let (index, ty) = structure.field(&name).context(Invalid)?;
                Ok(Step::member(record, index, ty))
            })?,
            At { sequence, index } => Step::checked(|| {
                Ok(Step::member(
                    sequence,
                    index,
                    self.types[&kind(sequence).context(Incompatible)?].item()?,
                ))
            })?,
            Length { sequence } => {
                let (quantity, ty) = bind("result-kind")?;
                ty.dimensionless()?;
                Step::new(Some(quantity), move |e, f| {
                    let group = &f.values[sequence];
                    if *group == Unknown {
                        return Ok(Unknown);
                    }
                    Ok(Value::normalized(
                        quantity,
                        Fraction::integer(e.group(group)?.len() as i128),
                    ))
                })
                .requiring(
                    kind(sequence).is_some_and(|id| matches!(self.types[&id], Type::Sequence(_))),
                )
            }
            Add(b) | Subtract(b) | Multiply(b) | Divide(b) => {
                let quantity = if matches!(op, Multiply(_) | Divide(_)) {
                    let (id, ty) = bind("result-kind")?;
                    check_type(ty.scalar()?.1.is_none())?;
                    Some(id)
                } else {
                    None
                };
                Step::checked(|| {
                    let out = self.arithmetic_kind(
                        &op,
                        kind(b.left).context(Incompatible)?,
                        kind(b.right).context(Incompatible)?,
                        quantity,
                    )?;
                    let divide = matches!(op, Divide(_));
                    let subtract = matches!(op, Subtract(_));
                    Ok(Step::new(Some(out), move |_, f| {
                        let (l, r) = (&f.values[b.left], &f.values[b.right]);
                        if *l == Unknown || *r == Unknown {
                            if divide && *r != Unknown {
                                ensure!(r.number()?.1 != Fraction::ZERO, Arithmetic);
                            }
                            return Ok(Unknown);
                        }
                        let (x, y) = (l.number()?.1, r.number()?.1);
                        let value = if quantity.is_none() {
                            x.plus(y, subtract)?
                        } else {
                            x.product(y, divide)?
                        };
                        Ok(Value::normalized(out, value))
                    }))
                })?
            }
            Equal(b) | Greater(b) | And(b) | Or(b) => {
                let valid = kind(b.left) == kind(b.right)
                    && match (kind(b.left).map(|id| &self.types[&id]), &op) {
                        (Some(Type::Structure(_) | Type::Sequence(_)), Equal(_)) => false,
                        (_, Equal(_))
                        | (Some(Type::Quantity(..)), Greater(_))
                        | (None, And(_) | Or(_)) => true,
                        _ => false,
                    };
                Step::new(None, move |e, f| {
                    let (l, r) = (&f.values[b.left], &f.values[b.right]);
                    if *l == Unknown || *r == Unknown {
                        return Ok(Unknown);
                    }
                    let value = match op {
                        Equal(_) => e.same(l, r)?,
                        Greater(_) => l.number()?.1 > r.number()?.1,
                        And(_) => l.truth()? && r.truth()?,
                        _ => l.truth()? || r.truth()?,
                    };
                    Ok(Truth { value })
                })
                .requiring(valid)
            }
            IsInteger { input } => Step::new(None, move |_, f| {
                let v = &f.values[input];
                if *v == Unknown {
                    return Ok(Unknown);
                }
                let [_, d] = v.number()?.1.into();
                Ok(Truth { value: d == 1 })
            })
            .requiring(kind(input).is_some_and(|id| matches!(self.types[&id], Type::Quantity(..)))),
            Not { input } => Step::new(None, move |_, f| {
                Ok(Value::decision(f.values[input].condition()?.map(|v| !v)))
            })
            .requiring(kind(input).is_none()),
            Choose { condition, yes, no } => Step::new(kind(yes), move |_, f| {
                Ok(match f.values[condition].condition()? {
                    Some(true) => f.values[yes].clone(),
                    Some(false) => f.values[no].clone(),
                    None => Unknown,
                })
            })
            .requiring(kind(condition).is_none() && kind(yes) == kind(no)),
            Call { args } => {
                let program = self.import_function(link("function")?, depth)?;
                self.bind_call(program, steps, args, 0)?
            }
            Fold(fold) => {
                let program = self.import_function(link("function")?, depth)?;
                check_type(program.signature.output.is_some())?;
                let mut slots = vec![fold.initial];
                slots.extend(fold.columns());
                let columns = slots.len() - 1;
                slots.extend(fold.args);
                self.bind_call(program, steps, slots, columns)?
            }
        })
    }

    /// The frame is in parameter order. In a fold, the accumulator precedes
    /// the aligned columns and the remaining inputs stay constant across rows.
    fn bind_call(
        &self,
        program: Rc<Program>,
        steps: &[Step],
        slots: Vec<usize>,
        columns: usize,
    ) -> Result<Step> {
        use Value::Unknown;
        check_type(program.signature.parameters.len() == slots.len())?;
        let output = program.signature.output;
        let preserves = columns == 0 || steps[slots[0]].output == output;
        Step::checked(|| {
            let mut accepts = true;
            for (i, (&slot, expected)) in slots.iter().zip(program.signature.kinds()).enumerate() {
                let mut ty = steps[slot].output;
                if (1..=columns).contains(&i) {
                    ty = Some(self.types[&ty.context(Incompatible)?].item()?);
                }
                accepts &= ty == expected;
            }
            Ok(Step::new(output, move |e, f| {
                let mut params: Vec<_> = slots.iter().map(|&i| f.values[i].clone()).collect();
                let mut groups = Vec::with_capacity(columns);
                for v in params.iter().skip(1).take(columns) {
                    if *v != Unknown {
                        groups.push(e.group(v)?.clone());
                    }
                }
                let rows = groups.first().map_or(1, |c| c.len());
                check_type(groups.iter().all(|c| c.len() == rows))?;
                let pending = params.contains(&Unknown);
                if pending || rows == 0 {
                    // A pending call pays for its signature. An empty fold uses
                    // only the signature already requested during binding.
                    if pending {
                        e.request_definition(program.id, f.depth + 1, true)?;
                    }
                    check_type(accepts && preserves)?;
                    return Ok(if pending {
                        Unknown
                    } else {
                        params.swap_remove(0)
                    });
                }
                for row in 0..rows {
                    for (arg, c) in params.iter_mut().skip(1).zip(&groups) {
                        *arg = c[row].clone();
                    }
                    let next = e.invoke(&program, &params, f.depth + 1)?;
                    check_type(preserves)?;
                    if columns == 0 || next == Unknown {
                        return Ok(next);
                    }
                    params[0] = next;
                }
                Ok(params.swap_remove(0))
            }))
        })
    }

    fn arithmetic_kind(&self, op: &Op, a: Id, b: Id, output: Option<Id>) -> Result<Id> {
        let (dim_a, delta_a) = self.types[&a].scalar()?;
        let (dim_b, delta_b) = self.types[&b].scalar()?;
        if let Some(kind) = output {
            let (dim, _) = self.types[&kind].scalar()?;
            check_type(delta_a.is_none() && delta_b.is_none())?;
            let mut expected = dim_a.as_ref().clone();
            expected.add(dim_b, if matches!(op, Divide(_)) { -1 } else { 1 })?;
            check_type(&expected == dim.as_ref())?;
            return Ok(kind);
        }
        let sub = matches!(op, Subtract(_));
        Ok(match (delta_a, delta_b) {
            (None, None) if a == b => a,
            (Some(d), None) if b == d => a,
            (None, Some(d)) if a == d && !sub => b,
            (Some(d), Some(_)) if a == b && sub => d,
            _ => bail!(Incompatible),
        })
    }

    pub(super) fn group(&self, value: &Value) -> Result<&Rc<Vec<Value>>> {
        let Value::Group { record, schema } = value else {
            bail!(Incompatible)
        };
        self.groups.get(&(*schema, *record)).context(Invalid)
    }
}
