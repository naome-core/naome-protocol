//! Bind definitions by content ID. No symbol table, implicit unit catalog or
//! fallback to another version. Inspecting an import never grants permission to use it.
use super::{
    Document, Engine, Fraction, Id, Kind, MAX_ITEMS,
    Problem::*,
    SCOPE, Value, check_record, check_type,
    evaluator::Equations,
    program::{Body, Code, Program, Signature},
    relation::Relation,
    term::{Constructors, Datatype},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

pub(crate) fn label(s: &str) -> bool {
    s.len() <= super::MAX_TOKEN_BYTES && !s.trim().is_empty() && !s.chars().any(char::is_control)
}

pub(super) type Named<'a> = BTreeMap<&'a str, Id>;

/// Names, positions and types belong to the schema. Each row stores only the values.
pub(super) type Fields = BTreeMap<String, (usize, Id)>;

/// Consuming a binding makes duplicate, missing and unused operands errors.
pub(super) struct Bindings<'a>(BTreeMap<&'a str, Named<'a>>);
impl<'a> Bindings<'a> {
    pub fn new(doc: &'a Document) -> Result<Self> {
        Self::select(doc, |_| true)
    }

    pub fn select(doc: &'a Document, include: impl Fn(&str) -> bool) -> Result<Self> {
        ensure!(doc.inputs.len() <= super::MAX_LINKS, Limit);
        let mut roles = Self(BTreeMap::new());
        for edge in doc.inputs.iter().filter(|edge| include(&edge.role)) {
            let links = roles.0.entry(&edge.role).or_default();
            check_record(links.insert(&edge.qualifier, edge.target).is_none())?;
        }
        Ok(roles)
    }

    pub fn contains(&self, role: &str) -> bool {
        self.0.contains_key(role)
    }
    pub fn take(&mut self, role: &str) -> Named<'a> {
        self.0.remove(role).unwrap_or_default()
    }
    pub fn named(&mut self, role: &str, key: &str) -> Result<Id> {
        self.0
            .get_mut(role)
            .and_then(|v| v.remove(key))
            .context(Invalid)
    }
    pub fn one(&mut self, role: &str) -> Result<Id> {
        self.named(role, "")
    }
    pub fn optional(&mut self, role: &str) -> Result<Option<Id>> {
        self.0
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
        check_record(self.0.values().all(|v| v.is_empty()))
    }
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
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        terms: BTreeSet<String>,
    },
    "bytes" => Bytes {},
    "json" => Json {},
    "text" => Text { allow_empty: bool },
    "format" => Format { encoding: String },
    "structure" => Structure {},
    "sequence" => Sequence {},
    "method" => Method(Body),
    "rule" => Rule(Body),
    "datatype" => Datatype(Constructors),
    "assumption" => Assumption {
        #[serde(deserialize_with = "crate::profile::unique_json::buffered")]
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
    pub symbol: String,
    pub quantity: Id,
    factor: Fraction,
    offset: Fraction,
}

impl Unit {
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
    Quantity {
        dimension: Rc<Dimension>,
        difference: Option<Id>,
    },
    Unit(Rc<Unit>),
    Vocabulary(Rc<BTreeSet<String>>),
    Bytes,
    Json,
    Text {
        allow_empty: bool,
    },
    Format {
        validator: Id,
        raw: Id,
    },
    Structure(Rc<Fields>),
    Sequence(Id),
    Datatype(Rc<Datatype>),
    Assumption(Rc<Value>),
    Program(Rc<Program>),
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

    pub fn unit(&self) -> Result<&Rc<Unit>> {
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
                    Self::Quantity { .. }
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
        let Self::Quantity {
            dimension,
            difference,
        } = self
        else {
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

    fn resolve_definition(&mut self, id: Id, depth: usize, import: bool) -> Result<Type> {
        self.charge(depth)?;
        if !import {
            self.require_admission(id)?;
        } else if self.grants.require_all_imports {
            ensure!(self.grants.definitions.contains(&id), Unadmitted(id));
        }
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
        let spec = match body {
            Definition::BaseDimension {} => Type::Dimension(Dimension([(id, 1)].into()).into()),
            Definition::Dimension { powers } => {
                let factors = links.indexed("factor")?;
                check_record(powers.len() == factors.len() && powers.len() <= 32)?;
                let mut dim = Dimension::default();
                for (id, power) in factors.into_iter().zip(powers) {
                    check_record(power != 0)?;
                    let d = self.definition(id, child)?;
                    let Type::Dimension(other) = d else {
                        bail!(Incompatible)
                    };
                    dim.add(&other, i32::from(power))?;
                }
                Type::Dimension(dim.into())
            }
            Definition::Quantity {} => {
                let d = self.definition(links.one("dimension")?, child)?;
                let Type::Dimension(dim) = d else {
                    bail!(Incompatible)
                };
                Type::Quantity {
                    dimension: dim,
                    difference: None,
                }
            }
            Definition::Point {} => {
                let difference = links.one("difference")?;
                let q = self.definition(difference, child)?;
                let (dim, point) = q.scalar()?;
                check_type(point.is_none())?;
                Type::Quantity {
                    dimension: dim.clone(),
                    difference: Some(difference),
                }
            }
            Definition::Unit {
                symbol,
                factor,
                offset,
            } => {
                let quantity = links.one("quantity")?;
                let q = self.definition(quantity, child)?;
                let (_, point) = q.scalar()?;
                check_record(label(&symbol) && factor > Fraction::ZERO)?;
                check_type(point.is_some() || offset == Fraction::ZERO)?;
                Type::Unit(Rc::new(Unit {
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
                let validator = links.one("validator")?;
                let check = self.function(validator, child)?;
                let [(_, raw)] = check.signature.parameters_for(None)? else {
                    bail!(Incompatible)
                };
                check_type(matches!(&self.types[raw], Type::Bytes))?;
                Type::Format {
                    validator,
                    raw: *raw,
                }
            }
            Definition::Structure {} => {
                let mut fields = BTreeMap::new();
                let declared = links.take("field-type");
                ensure!(declared.len() <= MAX_ITEMS, Limit);
                // Bind the slots once in canonical name order.
                for (index, (key, t)) in declared.into_iter().enumerate() {
                    check_record(label(key))?;
                    self.definition(t, child)?.data_type()?;
                    fields.insert(key.to_owned(), (index, t));
                }
                check_record(!fields.is_empty())?;
                Type::Structure(fields.into())
            }
            Definition::Sequence {} => {
                let t = links.one("item-type")?;
                self.definition(t, child)?.data_type()?;
                Type::Sequence(t)
            }
            Definition::Datatype(body) => {
                Type::Datatype(body.bind(id, &mut links, self, child)?.into())
            }
            Definition::Assumption { value } => {
                let schema = links.one("type")?;
                self.definition(schema, child)?;
                Type::Assumption(self.literal(schema, &value)?.into())
            }
            Definition::Evaluator(body) => body.bind(id, &mut links, self, child)?,
            Definition::Machine { parameters } => {
                let signature = Signature::bind(parameters, &mut links, self, child)?;
                signature.machine(id, &mut links, self, child)?
            }
            Definition::Wasm {
                parameters,
                abi,
                module,
            } => {
                check_record(abi == super::WASM_ABI)?;
                let signature = Signature::bind(parameters, &mut links, self, child)?;
                if let Some(output) = signature.output {
                    check_type(!matches!(
                        self.types[&output],
                        Type::Structure(_) | Type::Sequence(_)
                    ))?;
                }
                if !inspect_only {
                    ensure!(self.grants.wasm.contains_key(&id), UnapprovedModule(id));
                }
                signature.program(Code::Wasm(super::portable::Module::bind(
                    id, &module, self,
                )?))
            }
            Definition::Relation(body) => {
                Type::Relation(body.bind(&mut links, self, child)?.into())
            }
            Definition::Method(body) => body.bind(&mut links, true, self, child)?,
            Definition::Rule(body) => body.bind(&mut links, false, self, child)?,
        };
        links.finish()?;
        Ok(spec)
    }

    pub(super) fn linear_ratio(&mut self, [source, target]: [Id; 2]) -> Result<Fraction> {
        let from = self.definition(source, 0)?;
        let from = from.unit()?;
        let to = self.definition(target, 0)?;
        let to = to.unit()?;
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
        let definition = self.definition(id, 0)?;
        let unit = definition.unit()?;
        Ok(Value::Number {
            quantity: unit.quantity,
            value: unit.express(amount)?,
            unit: Some(id),
        })
    }
}
