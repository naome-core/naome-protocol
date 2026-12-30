//! Bind definitions by content ID. No symbol table, implicit unit catalog or
//! fallback to another version. Inspecting an import never grants permission to use it.
use super::{
    Engine, Fraction, MAX_ITEMS,
    Problem::*,
    SCOPE, Value, check_record, check_type,
    evaluator::Equations,
    program::{Body, Code, Program},
    relation::Relation,
    term::{Constructors, Datatype},
};
use crate::prelude::*;
use std::rc::Rc;

pub(crate) fn label(s: &str) -> bool {
    s.len() <= super::MAX_TOKEN_BYTES && !s.trim().is_empty() && !s.chars().any(char::is_control)
}

pub(super) type Named<'a> = BTreeMap<&'a str, Id>;

/// A structure is an ordered, typed argument list. Its validator receives it unchanged.
pub(super) struct Structure {
    pub fields: Vec<(String, Id)>,
    pub validator: Option<Rc<Program>>,
    pub relations: BTreeMap<String, Id>,
}

impl Structure {
    pub fn field(&self, name: &str) -> Option<(usize, Id)> {
        let i = self
            .fields
            .binary_search_by(|(key, _)| key.as_str().cmp(name))
            .ok()?;
        Some((i, self.fields[i].1))
    }
}

/// Consuming a binding makes duplicate, missing and unused operands errors.
#[derive(Default)]
pub(super) struct Bindings<'a> {
    open: BTreeMap<&'a str, Named<'a>>,
    /// Already checked by the relation interpreter, indexed by role for structural invariants.
    pub relations: Named<'a>,
}
impl<'a> Bindings<'a> {
    pub fn new(doc: &'a Document) -> Result<Self> {
        Self::select(doc, |_| true)
    }

    pub fn select(doc: &'a Document, include: impl Fn(&str) -> bool) -> Result<Self> {
        ensure!(doc.inputs.len() <= super::MAX_LINKS, Limit);
        let mut roles = Self::default();
        for edge in doc.inputs.iter().filter(|edge| include(&edge.role)) {
            let links = roles.open.entry(&edge.role).or_default();
            check_record(links.insert(&edge.qualifier, edge.target).is_none())?;
        }
        Ok(roles)
    }

    pub fn contains(&self, role: &str) -> bool {
        self.open.contains_key(role)
    }
    pub fn take(&mut self, role: &str) -> Named<'a> {
        self.open.remove(role).unwrap_or_default()
    }
    pub fn named(&mut self, role: &str, key: &str) -> Result<Id> {
        self.open
            .get_mut(role)
            .and_then(|v| v.remove(key))
            .context(Invalid)
    }
    pub fn one(&mut self, role: &str) -> Result<Id> {
        self.named(role, "")
    }
    pub fn optional(&mut self, role: &str) -> Result<Option<Id>> {
        self.open
            .get_mut(role)
            .map(|map| map.remove("").context(Invalid))
            .transpose()
    }
    pub fn source(&mut self) -> Result<(&'a str, Id)> {
        let sources = self.take("source-input");
        check_record(sources.len() == 1)?;
        sources.into_iter().next().context(Invalid)
    }
    pub fn indexed(&mut self, role: &str) -> Result<Vec<Id>> {
        let map = self.take(role);
        ensure!(map.len() <= MAX_ITEMS, Limit);
        (0..map.len())
            .map(|i| map.get(i.to_string().as_str()).copied().context(Invalid))
            .collect()
    }
    pub fn finish(self) -> Result<()> {
        check_record(self.open.values().all(|v| v.is_empty()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Checker {
    pub method: String,
    pub predicate: String,
    pub witnesses: BTreeMap<String, Option<String>>,
}

vocabulary! {
    pub(super) enum Definition, "type", DEFINITION_TYPES;
    "base_dimension" => BaseDimension {},
    "dimension" => Dimension { powers: Vec<i8> },
    "quantity" => Quantity {},
    "point" => Point {},
    "unit" => Unit {
        symbol: String,
        #[serde(deserialize_with = "Fraction::buffered")]
        factor: Fraction,
        #[serde(default = "zero")]
        #[serde(deserialize_with = "Fraction::buffered")]
        offset: Fraction,
    },
    "vocabulary" => Vocabulary {
        #[serde(deserialize_with = "unique_json::set")]
        terms: BTreeSet<String>,
    },
    "bytes" => Bytes {},
    "json" => Json {},
    "text" => Text { allow_empty: bool },
    "format" => Format { encoding: String },
    "structure" => Structure {},
    "sequence" => Sequence {},
    "resources" => Resources { operations: usize, result_nodes: usize },
    "method" => Method(Body),
    "checker" => Checker(Checker),
    "rule" => Rule(Body),
    "datatype" => Datatype(Constructors),
    "assumption" => Assumption {
        #[serde(deserialize_with = "unique_json::buffered")]
        value: serde_json::Value,
    },
    "evaluator" => Evaluator(Equations),
    "machine" => Machine { parameters: Vec<String> },
    "wasm" => Wasm { parameters: Vec<String>, abi: String, module: String },
    "relation" => Relation(Relation),
}

fn zero() -> Fraction {
    Fraction::ZERO
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Dimension(BTreeMap<Id, i32>);
impl Dimension {
    pub fn add(&mut self, dim: &Self, power: i32) -> Result<()> {
        for (&base, &exponent) in &dim.0 {
            let n = self.0.entry(base).or_default();
            *n += exponent * power;
            if *n == 0 {
                self.0.remove(&base);
            }
        }
        ensure!(
            self.0.len() <= 32 && self.0.values().all(|x| x.abs() <= 64),
            Limit
        );
        Ok(())
    }
}

pub(super) struct Unit {
    pub id: Id,
    pub symbol: String,
    pub quantity: Id,
    factor: Fraction,
    offset: Fraction,
}

impl Unit {
    /// A bound unit carries its identity so each use still pays for admission.
    pub fn apply(&self, engine: &mut Engine<'_>, n: Fraction, depth: usize) -> Result<Value> {
        engine.request_definition(self.id, depth, false)?;
        self.normalize(n)
    }

    pub fn normalize(&self, n: Fraction) -> Result<Value> {
        Ok(Value::normalized(
            self.quantity,
            n.scale(self.factor, self.offset, false)?,
        ))
    }

    pub fn express(&self, (kind, n): (Id, Fraction)) -> Result<Fraction> {
        check_type(kind == self.quantity)?;
        n.scale(self.factor, self.offset, true)
    }
}

// Cache the typed binding itself. Immutable programs and composite definitions
// can be used during further resolution without copying their contents.
#[derive(Clone)]
pub(super) enum Type {
    Dimension(Rc<Dimension>),
    /// Dimension and, only for affine points, the type of their difference.
    Quantity(Rc<Dimension>, Option<Id>),
    Unit(Rc<Unit>),
    Vocabulary(Rc<BTreeSet<String>>),
    Bytes,
    Json,
    Text {
        allow_empty: bool,
    },
    Format {
        validator: Rc<Program>,
        raw: Id,
    },
    Structure(Rc<Structure>),
    Sequence(Id),
    Datatype(Rc<Datatype>),
    Assumption(Rc<Value>),
    Program(Rc<Program>),
    Resources(usize, usize),
    Checker(Rc<Checker>, Rc<Program>),
    Relation(Rc<Relation>),
}
impl Type {
    // A JSON string is a byte-encoded value, but cannot carry a plan or log.
    pub fn accepts_document(&self) -> bool {
        matches!(self, Self::Bytes | Self::Json | Self::Format { .. })
    }

    pub fn accepts_bytes(&self) -> bool {
        self.accepts_document() || matches!(self, Self::Text { .. })
    }

    pub fn unit(self) -> Result<Rc<Unit>> {
        let Self::Unit(unit) = self else {
            bail!(Incompatible)
        };
        Ok(unit)
    }

    pub fn check_symbol(&self, term: &str) -> Result<()> {
        check_type(matches!(self, Self::Vocabulary(terms) if terms.contains(term)))
    }

    // A predicate reads assessment evidence. Only the assessment entry
    // point may select it, never a function import or an ordinary call.
    pub fn function(self) -> Result<Rc<Program>> {
        let Self::Program(program) = self else {
            bail!(Incompatible)
        };
        check_type(program.signature.predicate.is_none())?;
        Ok(program)
    }

    pub fn item(&self) -> Result<Id> {
        let Self::Sequence(kind) = self else {
            bail!(Incompatible)
        };
        Ok(*kind)
    }

    pub fn data_type(&self) -> Result<()> {
        check_type(
            self.accepts_bytes()
                || matches!(
                    self,
                    Self::Quantity(..)
                        | Self::Vocabulary(_)
                        | Self::Structure(_)
                        | Self::Sequence(_)
                        | Self::Datatype(_)
                ),
        )
    }
    pub(super) fn dimensionless(&self) -> Result<()> {
        let (dim, point) = self.scalar()?;
        check_type(point.is_none() && dim.0.is_empty())
    }

    pub fn scalar(&self) -> Result<(&Rc<Dimension>, Option<Id>)> {
        let Self::Quantity(dimension, difference) = self else {
            bail!(Incompatible)
        };
        Ok((dimension, *difference))
    }
}

impl Engine<'_> {
    pub(super) fn function(&mut self, id: Id, depth: usize) -> Result<Rc<Program>> {
        self.definition(id, depth)?.function()
    }

    pub(super) fn definition(&mut self, id: Id, depth: usize) -> Result<Type> {
        self.resolve_definition(id, depth, false)
    }

    pub(super) fn require_admission(&mut self, id: Id) -> Result<()> {
        ensure!(self.grants.definitions.contains(&id), Unadmitted(id));
        self.inspected_only.remove(&id);
        Ok(())
    }

    /// Check the entire imported definition even if it is never selected.
    /// A later call or premise read checks admission again, before cache access.
    pub(super) fn inspect_import(&mut self, id: Id, depth: usize) -> Result<Type> {
        self.resolve_definition(id, depth, true)
    }

    pub(super) fn request_definition(&mut self, id: Id, depth: usize, import: bool) -> Result<()> {
        self.charge(depth)?;
        if !import {
            self.require_admission(id)?;
        } else if self.grants.require_all_imports {
            ensure!(self.grants.definitions.contains(&id), Unadmitted(id));
        }
        Ok(())
    }

    fn resolve_definition(&mut self, id: Id, depth: usize, import: bool) -> Result<Type> {
        self.request_definition(id, depth, import)?;
        if let Some(t) = self.types.get(&id) {
            return Ok(t.clone());
        }
        // A mapping binds a fresh set of types. It cannot undo a use of
        // the same definition in another domain of this calculation.
        if import && !self.trace.definitions.contains(&id) {
            self.inspected_only.insert(id);
        }
        let bound = self
            .bind_definition(id, depth + 1, import && !self.grants.require_all_imports)
            .map_err(|error| {
                if error.downcast_ref() == Some(&Invalid) {
                    error.context(InvalidDefinition(id))
                } else {
                    error
                }
            })?;
        self.trace.definitions.insert(id);
        ensure!(self.trace.definitions.len() <= MAX_ITEMS, Limit);
        self.types.insert(id, bound.clone());
        Ok(bound)
    }
}

/// Resolve the operands of one definition. All of its declarations use the
/// same link set, engine and child depth, including unused imports.
pub(super) struct Binder<'a, 'doc> {
    pub id: Id,
    pub links: Bindings<'doc>,
    pub engine: &'a mut Engine<'doc>,
    pub depth: usize,
}

impl Binder<'_, '_> {
    pub fn definition(&mut self, id: Id) -> Result<Type> {
        self.engine.definition(id, self.depth)
    }

    pub fn named(&mut self, role: &str, qualifier: &str) -> Result<(Id, Type)> {
        let id = self.links.named(role, qualifier)?;
        Ok((id, self.definition(id)?))
    }

    pub fn slot(&mut self, name: String, kind: Id) -> Result<(String, Id)> {
        check_record(label(&name))?;
        self.definition(kind)?.data_type()?;
        Ok((name, kind))
    }

    fn dimension(&mut self, id: Id) -> Result<Rc<Dimension>> {
        match self.definition(id)? {
            Type::Dimension(dim) => Ok(dim),
            _ => bail!(Incompatible),
        }
    }
}

impl Engine<'_> {
    fn bind_definition(&mut self, id: Id, child: usize, inspect_only: bool) -> Result<Type> {
        let doc = self.document(id)?;
        check_record(
            doc.kind == Kind::Profile
                && doc.scope == SCOPE
                && doc.fields.len() == 3
                && label(&doc.subject),
        )?;
        let version: &str = doc.field("version").context(Invalid)?;
        let domain: &str = doc.field("domain").context(Invalid)?;
        check_record(label(version) && label(domain))?;
        ensure!(domain == "*" || domain == self.target.scope, OutsideScope);
        let mut links = Bindings::new(doc)?;
        links.source()?;
        links.one("responsible")?;
        if let Some(id) = links.optional("previous-version")? {
            let previous = self.document(id)?;
            let old: &str = previous.field("version").context(Invalid)?;
            check_record(
                previous.kind == Kind::Profile
                    && previous.scope == SCOPE
                    && label(old)
                    && old != version,
            )?;
        }
        let body = doc
            .structured_field::<Definition>("definition")
            .context(Invalid)?;
        if let Some(contract) = links.optional("resources")? {
            check_record(matches!(
                body,
                Definition::Method(_)
                    | Definition::Rule(_)
                    | Definition::Checker(_)
                    | Definition::Evaluator(_)
                    | Definition::Machine { .. }
                    | Definition::Wasm { .. }
            ))?;
            let Type::Resources(operations, nodes) = self.definition(contract, child)? else {
                bail!(Incompatible)
            };
            // Profiles constrain the whole calculation, including work already
            // done and every further import. No call receives a fresh allowance.
            ensure!(self.trace.operations <= operations, Budget);
            self.operation_limit = self.operation_limit.min(operations);
            self.budget = self.budget.min(operations);
            self.result_limit = self.result_limit.min(nodes);
            self.trace.result_nodes.get_or_insert(0);
        }
        let mut ctx = Binder {
            id,
            links,
            engine: self,
            depth: child,
        };
        let spec = match body {
            Definition::Resources {
                operations,
                result_nodes,
            } => {
                ensure!(
                    operations <= crate::evaluation::MAX_EVALUATION_STEPS
                        && result_nodes <= super::MAX_RESULT_NODES,
                    Limit
                );
                Type::Resources(operations, result_nodes)
            }
            Definition::BaseDimension {} => Type::Dimension(Dimension([(id, 1)].into()).into()),
            Definition::Dimension { powers } => {
                let factors = ctx.links.indexed("factor")?;
                check_record(powers.len() == factors.len() && powers.len() <= 32)?;
                let mut dim = Dimension::default();
                for (id, power) in factors.into_iter().zip(powers) {
                    check_record(power != 0)?;
                    let other = ctx.dimension(id)?;
                    dim.add(&other, i32::from(power))?;
                }
                Type::Dimension(dim.into())
            }
            Definition::Quantity {} => {
                let id = ctx.links.one("dimension")?;
                let dimension = ctx.dimension(id)?;
                Type::Quantity(dimension, None)
            }
            Definition::Point {} => {
                let (difference, q) = ctx.named("difference", "")?;
                let (dim, point) = q.scalar()?;
                check_type(point.is_none())?;
                Type::Quantity(dim.clone(), Some(difference))
            }
            Definition::Unit {
                symbol,
                factor,
                offset,
            } => {
                let (quantity, q) = ctx.named("quantity", "")?;
                let (_, point) = q.scalar()?;
                check_record(label(&symbol) && factor > Fraction::ZERO)?;
                check_type(point.is_some() || offset == Fraction::ZERO)?;
                Type::Unit(Rc::new(Unit {
                    id,
                    symbol,
                    quantity,
                    factor,
                    offset,
                }))
            }
            Definition::Vocabulary { terms } => {
                let n = terms.len();
                check_record((1..=MAX_ITEMS).contains(&n) && terms.iter().all(|s| label(s)))?;
                Type::Vocabulary(terms.into())
            }
            Definition::Bytes {} => Type::Bytes,
            Definition::Json {} => Type::Json,
            Definition::Text { allow_empty } => Type::Text { allow_empty },
            Definition::Format { encoding } => {
                check_record(label(&encoding))?;
                let validator = ctx.named("validator", "")?.1.function()?;
                let raw = validator.signature.unary(None)?;
                check_type(matches!(ctx.engine.types[&raw], Type::Bytes))?;
                Type::Format { raw, validator }
            }
            Definition::Structure {} => {
                let declared = ctx.links.take("field-type");
                ensure!(declared.len() <= MAX_ITEMS, Limit);
                check_record(!declared.is_empty())?;
                let mut fields = Vec::with_capacity(declared.len());
                for (name, kind) in declared {
                    fields.push(ctx.slot(name.into(), kind)?);
                }
                let validator = ctx
                    .links
                    .optional("validator")?
                    .map(|id| ctx.definition(id)?.function())
                    .transpose()?;
                if let Some(p) = &validator {
                    check_type(p.signature.parameters_for(None)? == fields)?;
                }
                let mut relations = BTreeMap::new();
                for (role, relation) in ctx.links.take("relation-type") {
                    check_record(ctx.definition(relation)?.relation()?.role == role)?;
                    relations.insert(role.to_owned(), relation);
                }
                Type::Structure(Rc::new(Structure {
                    fields,
                    validator,
                    relations,
                }))
            }
            Definition::Sequence {} => {
                let (item, kind) = ctx.named("item-type", "")?;
                kind.data_type()?;
                Type::Sequence(item)
            }
            Definition::Datatype(body) => Type::Datatype(body.bind(&mut ctx)?.into()),
            Definition::Assumption { value } => {
                let (schema, _) = ctx.named("type", "")?;
                Type::Assumption(ctx.engine.literal(schema, &value)?.into())
            }
            Definition::Evaluator(body) => body.bind(&mut ctx)?,
            Definition::Machine { parameters } => ctx.signature(parameters)?.machine(&mut ctx)?,
            Definition::Wasm {
                parameters,
                abi,
                module,
            } => {
                check_record(abi == super::WASM_ABI)?;
                let signature = ctx.signature(parameters)?;
                if let Some(output) = signature.output {
                    check_type(!matches!(
                        ctx.engine.types[&output],
                        Type::Structure(_) | Type::Sequence(_)
                    ))?;
                }
                if !inspect_only {
                    ensure!(
                        ctx.engine.grants.wasm.contains_key(&id),
                        UnapprovedModule(id)
                    );
                }
                signature.program(
                    id,
                    Code::Wasm(super::portable::Module::bind(id, &module, ctx.engine)?),
                )
            }
            Definition::Relation(body) => Type::Relation(body.bind(&mut ctx)?.into()),
            Definition::Method(body) => body.bind(&mut ctx, true)?,
            Definition::Checker(checker) => {
                let program = ctx.named("method", "")?.1.function()?;
                let parameters = &program.signature.parameters;
                let witnesses = &checker.witnesses;
                check_record(
                    label(&checker.method)
                        && label(&checker.predicate)
                        && crate::evaluation::Method::identify(&checker.method)
                            == crate::evaluation::Method::Custom
                        && (1..=parameters.len()).contains(&witnesses.len())
                        && witnesses.iter().all(|(name, role)| {
                            role.as_deref().is_none_or(label)
                                && parameters.iter().any(|(slot, _)| slot == name)
                        }),
                )?;
                check_type(program.signature.output.is_some())?;
                Type::Checker(checker.into(), program)
            }
            Definition::Rule(body) => body.bind(&mut ctx, false)?,
        };
        ctx.links.finish()?;
        Ok(spec)
    }

    pub(super) fn linear_ratio(&mut self, [source, target]: [Id; 2]) -> Result<Fraction> {
        let from = self.definition(source, 0)?.unit()?;
        let to = self.definition(target, 0)?.unit()?;
        check_type(
            from.quantity == to.quantity && self.types[&from.quantity].scalar()?.1.is_none(),
        )?;
        to.factor.product(from.factor, true)
    }

    pub(super) fn normalize(&mut self, id: Id, n: Fraction, depth: usize) -> Result<Value> {
        self.definition(id, depth)?.unit()?.normalize(n)
    }

    pub(super) fn convert(&mut self, value: Value, id: Id) -> Result<Value> {
        let amount = value.number()?;
        let unit = self.definition(id, 0)?.unit()?;
        Ok(Value::Number {
            quantity: unit.quantity,
            value: unit.express(amount)?,
            unit: Some(id),
        })
    }
}
