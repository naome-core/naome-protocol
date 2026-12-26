//! Bind definitions by content ID. No symbol table, implicit unit catalog or
//! fallback to another version. Every referenced definition needs admission.
use super::{
    Document, Engine, Fraction, Id, Kind, MAX_ITEMS,
    Problem::*,
    SCOPE, Value,
    evaluator::Equations,
    program::{Body, Program},
    term::{Constructors, Datatype},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

pub(super) fn label(s: &str) -> bool {
    s.len() <= 256 && !s.trim().is_empty() && !s.chars().any(char::is_control)
}

pub(super) type Named<'a> = BTreeMap<&'a str, Id>;

/// Consuming a binding makes duplicate, missing and unused operands errors.
pub(super) struct Bindings<'a>(BTreeMap<&'a str, Named<'a>>);
impl<'a> Bindings<'a> {
    pub fn new(doc: &'a Document) -> Result<Self> {
        ensure!(doc.inputs.len() <= super::MAX_LINKS, Limit);
        let mut roles = Self(BTreeMap::new());
        for edge in &doc.inputs {
            let links = roles.0.entry(&edge.role).or_default();
            ensure!(
                links.insert(&edge.qualifier, edge.target).is_none(),
                Invalid
            );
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
    pub fn source(&mut self) -> Result<Id> {
        let sources = self.take("source-input");
        ensure!(sources.len() == 1, Invalid);
        sources.into_values().next().context(Invalid)
    }
    pub fn indexed(&mut self, role: &str) -> Result<Vec<Id>> {
        let map = self.take(role);
        ensure!(map.len() <= MAX_ITEMS, Limit);
        (0..map.len())
            .map(|i| map.get(i.to_string().as_str()).copied().context(Invalid))
            .collect()
    }
    pub fn finish(self) -> Result<()> {
        ensure!(self.0.values().all(|v| v.is_empty()), Invalid);
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Definition {
    BaseDimension {},
    Dimension {
        powers: Vec<i8>,
    },
    Quantity {},
    Point {},
    Unit {
        symbol: String,
        factor: Fraction,
        #[serde(default = "zero")]
        offset: Fraction,
    },
    Vocabulary {
        terms: Vec<String>,
    },
    Structure {},
    Sequence {},
    Datatype(Constructors),
    Assumption {
        value: serde_json::Value,
    },
    Evaluator(Equations),
    Method(Body),
    Rule(Body),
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

pub(super) enum Type {
    Dimension(Dimension),
    Quantity {
        dimension: Dimension,
        difference: Option<Id>,
    },
    Unit {
        quantity: Id,
        factor: Fraction,
        offset: Fraction,
    },
    Vocabulary(BTreeSet<String>),
    Structure(BTreeMap<String, Id>),
    Sequence(Id),
    Datatype(Datatype),
    Assumption(Value),
    Program(Program),
}
impl Type {
    pub fn data_type(&self) -> Result<()> {
        ensure!(
            !matches!(
                self,
                Self::Program(_) | Self::Assumption(_) | Self::Unit { .. } | Self::Dimension(_)
            ),
            Incompatible
        );
        Ok(())
    }
    pub fn scalar(&self) -> Result<(&Dimension, Option<Id>)> {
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
    pub(super) fn definition(&mut self, id: Id, depth: usize) -> Result<Rc<Type>> {
        self.charge(depth)?;
        if let Some(t) = self.types.get(&id) {
            return Ok(t.clone());
        }
        ensure!(self.admitted.contains(&id), Unadmitted(id));
        let bound = self.bind_definition(id, depth + 1).map_err(|error| {
            if error.downcast_ref() == Some(&Invalid) {
                error.context(InvalidDefinition(id))
            } else {
                error
            }
        })?;
        ensure!(self.types.len() < MAX_ITEMS, Limit);
        let bound = Rc::new(bound);
        self.types.insert(id, bound.clone());
        Ok(bound)
    }

    fn bind_definition(&mut self, id: Id, child: usize) -> Result<Type> {
        let doc = self.document(id)?;
        ensure!(
            doc.kind == Kind::Profile
                && doc.scope == SCOPE
                && doc.fields.len() == 3
                && label(&doc.subject),
            Invalid
        );
        let version: String = doc.field("version").context(Invalid)?;
        let domain: String = doc.field("domain").context(Invalid)?;
        ensure!(label(&version) && label(&domain), Invalid);
        ensure!(domain == "*" || domain == self.scope, OutsideScope);
        let mut links = Bindings::new(doc)?;
        links.source()?;
        links.one("responsible")?;
        if links.contains("previous-version") {
            let previous = self.document(links.one("previous-version")?)?;
            let old: String = previous.field("version").context(Invalid)?;
            ensure!(
                previous.kind == Kind::Profile
                    && previous.scope == SCOPE
                    && label(&old)
                    && old != version,
                Invalid
            );
        }
        let body = doc.field::<Definition>("definition").context(Invalid)?;
        let spec = match body {
            Definition::BaseDimension {} => Type::Dimension(Dimension([(id, 1)].into())),
            Definition::Dimension { powers } => {
                let factors = links.indexed("factor")?;
                ensure!(powers.len() == factors.len() && powers.len() <= 32, Invalid);
                let mut dim = Dimension::default();
                for (id, power) in factors.into_iter().zip(powers) {
                    ensure!(power != 0, Invalid);
                    let d = self.definition(id, child)?;
                    let Type::Dimension(other) = &*d else {
                        bail!(Incompatible)
                    };
                    dim.add(other, i32::from(power))?;
                }
                Type::Dimension(dim)
            }
            Definition::Quantity {} => {
                let d = self.definition(links.one("dimension")?, child)?;
                let Type::Dimension(dim) = &*d else {
                    bail!(Incompatible)
                };
                Type::Quantity {
                    dimension: dim.clone(),
                    difference: None,
                }
            }
            Definition::Point {} => {
                let difference = links.one("difference")?;
                let q = self.definition(difference, child)?;
                let (dim, point) = q.scalar()?;
                ensure!(point.is_none(), Incompatible);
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
                ensure!(label(&symbol) && factor > Fraction::ZERO, Invalid);
                ensure!(point.is_some() || offset == Fraction::ZERO, Incompatible);
                Type::Unit {
                    quantity,
                    factor,
                    offset,
                }
            }
            Definition::Vocabulary { terms } => {
                let n = terms.len();
                ensure!(
                    (1..=MAX_ITEMS).contains(&n) && terms.iter().all(|s| label(s)),
                    Invalid
                );
                let terms = terms.into_iter().collect::<BTreeSet<_>>();
                ensure!(terms.len() == n, Invalid);
                Type::Vocabulary(terms)
            }
            Definition::Structure {} => {
                let mut fields = BTreeMap::new();
                let declared = links.take("field-type");
                ensure!(declared.len() <= MAX_ITEMS, Limit);
                for (key, t) in declared {
                    ensure!(label(key), Invalid);
                    self.definition(t, child)?.data_type()?;
                    fields.insert(key.to_owned(), t);
                }
                ensure!(!fields.is_empty(), Invalid);
                Type::Structure(fields)
            }
            Definition::Sequence {} => {
                let t = links.one("item-type")?;
                self.definition(t, child)?.data_type()?;
                Type::Sequence(t)
            }
            Definition::Datatype(body) => Type::Datatype(body.bind(id, &mut links, self, child)?),
            Definition::Assumption { value } => {
                let schema = links.one("type")?;
                self.definition(schema, child)?;
                Type::Assumption(self.literal(schema, &value)?)
            }
            Definition::Evaluator(body) => Type::Program(body.bind(id, &mut links, self, child)?),
            Definition::Method(body) => Type::Program(body.bind(&mut links, true, self, child)?),
            Definition::Rule(body) => Type::Program(body.bind(&mut links, false, self, child)?),
        };
        links.finish()?;
        Ok(spec)
    }

    pub(super) fn normalize(&mut self, id: Id, n: Fraction, depth: usize) -> Result<Value> {
        let unit = self.definition(id, depth)?;
        let Type::Unit {
            quantity,
            factor,
            offset,
        } = *unit
        else {
            bail!(Incompatible)
        };
        Ok(Value::Number {
            quantity,
            value: n.product(factor, false)?.plus(offset, false)?,
            unit: None,
        })
    }

    pub(super) fn convert(&mut self, value: Value, id: Id) -> Result<Value> {
        let (kind, n) = value.number()?;
        let unit = self.definition(id, 0)?;
        let Type::Unit {
            quantity,
            factor,
            offset,
        } = *unit
        else {
            bail!(Incompatible)
        };
        ensure!(kind == quantity, Incompatible);
        Ok(Value::Number {
            quantity,
            value: n.plus(offset, true)?.product(factor, true)?,
            unit: Some(id),
        })
    }
}
