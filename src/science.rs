//! Scientific definitions live in ordinary research records. Computation checks
//! the declared relationships between reported values. Only an assessment also
//! considers notices, the evidence horizon and other arguments.
//!
//! Use `Archive::document` or `nao put` for authoring. See the scientific
//! assessment specification for the record and instruction vocabulary.
mod definition;
mod number;
mod program;

use crate::{
    profile::{Document, Kind, RESEARCH_POLICY},
    store::{Archive, InventoryBudgetExceeded, InventoryReadBudget},
    wire::{Id, Record},
};
use Problem::*;
use anyhow::{Context, Result, bail, ensure};
use definition::{Bindings, Type, label};
pub use number::Fraction;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

pub const SCOPE: &str = "science-definition/1";
pub const METHOD: &str = "defined-rule";
pub const RULE_ROLE: &str = "science-rule";
pub const ADMISSION_ROLE: &str = "admit-definition";
pub const MAX_DEPTH: usize = 16;
pub const MAX_STEPS: usize = 256;
pub const MAX_ITEMS: usize = 1024;
/// A full structure definition can also link its source, author and predecessor.
pub const MAX_LINKS: usize = MAX_ITEMS + 3;

impl Document {
    pub(crate) fn definition_history(&self, edge: &crate::profile::Link) -> bool {
        self.kind == Kind::Profile
            && self.scope == SCOPE
            && edge.role == "previous-version"
            && edge.qualifier.is_empty()
    }

    pub(crate) fn science_rules(&self) -> impl Iterator<Item = &crate::profile::Link> {
        self.inputs
            .iter()
            .filter(|e| e.role == RULE_ROLE && e.qualifier.is_empty())
    }

    pub(crate) fn has_science_rule(&self) -> bool {
        matches!(self.kind, Kind::Claim | Kind::Assessment) && self.science_rules().next().is_some()
    }
}

/// Stable reasons for an open calculation, also used by the CLI and open tasks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Problem {
    Invalid,
    InvalidDefinition(Id),
    Unavailable(Id),
    Unadmitted(Id),
    OutsideScope,
    Incompatible,
    Arithmetic,
    Prerequisite,
    Budget,
    Depth,
    Limit,
}
impl Problem {
    pub fn code(self) -> &'static str {
        match self {
            Invalid => "invalid_science_record",
            InvalidDefinition(_) => "invalid_science_definition",
            Unavailable(_) => "science_input_unavailable",
            Unadmitted(_) => "unadmitted_definition",
            OutsideScope => "outside_science_scope",
            Incompatible => "incompatible_science_types",
            Arithmetic => "undefined_arithmetic",
            Prerequisite => "unmet_prerequisite",
            Budget => "science_budget_exhausted",
            Depth => "science_depth_limit",
            Limit => "science_limit",
        }
    }
    pub fn input(self) -> Option<Id> {
        match self {
            InvalidDefinition(id) | Unavailable(id) | Unadmitted(id) => Some(id),
            _ => None,
        }
    }
}
impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for Problem {}

/// Numbers are in the quantity's reference scale unless a unit was requested.
/// Compound values retain their record identity to avoid duplicating subgraphs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Value {
    Number {
        quantity: Id,
        value: Fraction,
        #[serde(skip_serializing_if = "Option::is_none")]
        unit: Option<Id>,
    },
    Symbol {
        vocabulary: Id,
        term: String,
    },
    Group {
        schema: Id,
        record: Id,
    },
    Truth {
        value: bool,
    },
}
impl Value {
    fn kind(&self) -> Option<Id> {
        match self {
            Self::Number { quantity, .. } => Some(*quantity),
            Self::Symbol { vocabulary, .. } => Some(*vocabulary),
            Self::Group { schema, .. } => Some(*schema),
            Self::Truth { .. } => None,
        }
    }
    fn number(&self) -> Result<(Id, Fraction)> {
        let Self::Number {
            quantity,
            value,
            unit: None,
        } = self
        else {
            bail!(Incompatible)
        };
        Ok((*quantity, *value))
    }
    pub(crate) fn truth(&self) -> Result<bool> {
        let Self::Truth { value } = self else {
            bail!(Incompatible)
        };
        Ok(*value)
    }
}

/// A reproducible calculation, separate from a claim's scientific standing.
#[derive(Debug, Serialize)]
pub struct Calculation {
    pub value: Value,
    pub definitions: BTreeSet<Id>,
    pub derivations: BTreeMap<Id, Value>,
    /// Each pair identifies the citing occurrence and its original source.
    pub sources: BTreeSet<(Id, Id)>,
    pub operations: usize,
}

type Documents = BTreeMap<Id, Document>;

/// One independent evaluation. Admission and caches never survive a change
/// of policy, horizon, subject or scope.
struct Engine<'a> {
    docs: &'a Documents,
    subject: &'a str,
    scope: &'a str,
    admitted: BTreeSet<Id>,
    types: BTreeMap<Id, Rc<Type>>,
    values: BTreeMap<Id, Value>,
    sources: BTreeSet<(Id, Id)>,
    budget: usize,
    operations: usize,
}

impl<'a> Engine<'a> {
    fn new(
        docs: &'a Documents,
        policy: &Document,
        target: &'a Document,
        budget: usize,
    ) -> Result<Self> {
        ensure!(
            policy.kind == Kind::Policy && policy.scope == RESEARCH_POLICY,
            Invalid
        );
        let mut admitted = BTreeSet::new();
        for edge in policy.inputs.iter().filter(|e| e.role == ADMISSION_ROLE) {
            ensure!(
                edge.qualifier.is_empty()
                    && edge.target.is_record()
                    && admitted.insert(edge.target),
                Invalid
            );
        }
        Ok(Self {
            docs,
            subject: &target.subject,
            scope: &target.scope,
            admitted,
            types: BTreeMap::new(),
            values: BTreeMap::new(),
            sources: BTreeSet::new(),
            budget,
            operations: 0,
        })
    }

    fn charge(&mut self, depth: usize) -> Result<()> {
        ensure!(depth <= MAX_DEPTH, Depth);
        ensure!(self.operations < self.budget, Budget);
        self.operations += 1;
        Ok(())
    }

    fn document(&self, id: Id) -> Result<&'a Document> {
        self.docs.get(&id).context(Unavailable(id))
    }

    fn finish(self, value: Value) -> Calculation {
        Calculation {
            value,
            definitions: self.types.into_keys().collect(),
            derivations: self
                .values
                .into_iter()
                .filter(|(id, _)| self.docs[id].kind == Kind::Derivation)
                .collect(),
            sources: self.sources,
            operations: self.operations,
        }
    }

    fn data(&mut self, id: Id, depth: usize) -> Result<Value> {
        self.charge(depth)?;
        if let Some(value) = self.values.get(&id) {
            return Ok(value.clone());
        }
        let doc = self.document(id)?;
        ensure!(
            doc.subject == self.subject && doc.scope == self.scope,
            OutsideScope
        );
        let mut links = Bindings::new(doc)?;
        let value = match doc.kind {
            Kind::Derivation => {
                ensure!(doc.fields.is_empty(), Invalid);
                let method = links.one("method")?;
                let inputs = links.take("input");
                let value = self.apply(method, inputs, depth + 1)?;
                ensure!(value.kind().is_some(), Incompatible);
                value
            }
            Kind::Occurrence if links.contains("unit") => {
                self.cite(id, doc, &mut links)?;
                let unit = links.one("unit")?;
                self.normalize(unit, doc.field("value").context(Invalid)?, depth + 1)?
            }
            Kind::Occurrence => {
                let schema = links.one("type")?;
                match &*self.definition(schema, depth + 1)? {
                    Type::Vocabulary(terms) => {
                        self.cite(id, doc, &mut links)?;
                        let term: String = doc.field("value").context(Invalid)?;
                        ensure!(terms.contains(&term), Incompatible);
                        Value::Symbol {
                            vocabulary: schema,
                            term,
                        }
                    }
                    Type::Structure(fields) => {
                        ensure!(doc.fields.is_empty(), Invalid);
                        for (name, kind) in fields {
                            let child = links.named("field", name)?;
                            ensure!(
                                self.data(child, depth + 1)?.kind() == Some(*kind),
                                Incompatible
                            );
                        }
                        Value::Group { schema, record: id }
                    }
                    Type::Sequence(kind) => {
                        ensure!(doc.fields.is_empty(), Invalid);
                        let items = links.indexed("item")?;
                        ensure!(!items.is_empty(), Invalid);
                        for item in items {
                            ensure!(
                                self.data(item, depth + 1)?.kind() == Some(*kind),
                                Incompatible
                            );
                        }
                        Value::Group { schema, record: id }
                    }
                    _ => bail!(Incompatible),
                }
            }
            _ => bail!(Invalid),
        };
        links.finish()?;
        ensure!(self.values.len() < MAX_ITEMS, Limit);
        self.values.insert(id, value.clone());
        Ok(value)
    }

    fn cite(&mut self, id: Id, doc: &Document, links: &mut Bindings<'_>) -> Result<()> {
        ensure!(doc.fields.len() == 1, Invalid);
        let source = links.source()?;
        self.sources.insert((id, source));
        Ok(())
    }
}

impl Archive {
    /// Record the receiver's explicit choice of definitions, with no implied
    /// permissions, transitive admission or assertion of validity. For notice
    /// keys and other conditions use the ordinary research policy document.
    pub fn science_policy(&self, receiver: &str, definitions: &[Id], access: Id) -> Result<Id> {
        let ids: BTreeSet<_> = definitions.iter().copied().collect();
        ensure!(
            label(receiver)
                && ids.len() == definitions.len()
                && ids.iter().all(|id| id.is_record()),
            Invalid
        );
        let links = ids
            .into_iter()
            .map(|id| crate::profile::link(ADMISSION_ROLE, id))
            .collect();
        self.document(
            &Document::new(
                Kind::Policy,
                receiver,
                RESEARCH_POLICY,
                serde_json::json!({"keys":{}}),
                links,
            )?,
            access,
        )
    }

    /// Recompute an occurrence or derived value at one horizon. This does
    /// not issue a receipt or decide which conflicting claims to accept.
    pub fn compute(
        &self,
        head: Id,
        policy: Id,
        input: Id,
        unit: Option<Id>,
        budget: usize,
    ) -> Result<Calculation> {
        self.with_read_view(|| {
            ensure!(budget <= crate::evaluation::MAX_EVALUATION_STEPS, Limit);
            let horizon = self.inventory_reader(head)?;
            let mut bytes = InventoryReadBudget::new(crate::evaluation::default_byte_limit());
            let policy = horizon.read_bounded(policy, &mut bytes).map_err(|e| {
                if e.is::<InventoryBudgetExceeded>() {
                    Limit
                } else {
                    Unavailable(policy)
                }
            })?;
            let mut roots = vec![input];
            roots.extend(unit);
            let mut docs = Documents::new();
            let walk = Self::walk_inputs(&roots, budget, 48, |id| {
                let raw = horizon.resolve_bounded(id, &mut bytes)?;
                if !id.is_record() {
                    return Ok(vec![]);
                }
                let record = Record::decode(&raw)?;
                // The walk also verifies the profile bytes and the access descriptor.
                docs.insert(id, Document::decode(&record)?);
                Ok(record.inputs().collect())
            })
            .context(Limit)?;
            ensure!(walk.step_budget.is_empty(), Budget);
            ensure!(walk.depth_limit.is_empty(), Depth);
            if let Some(&id) = walk.closure.frontier.keys().next() {
                bail!(Unavailable(id))
            }
            let target = docs.get(&input).context(Invalid)?;
            let mut engine = Engine::new(&docs, &policy, target, budget)?;
            let value = engine.data(input, 0)?;
            let result = if let Some(unit) = unit {
                engine.convert(value, unit)?
            } else {
                value
            };
            Ok(engine.finish(result))
        })
    }
}

/// Assessment already verified the evidence closure, access and notice search.
pub(crate) fn evaluate(
    docs: &Documents,
    policy: &Document,
    claim: &Document,
    argument: &Document,
    budget: usize,
) -> Result<Calculation> {
    let mut engine = Engine::new(docs, policy, claim, budget)?;
    let rule = claim.one(RULE_ROLE).context(Invalid)?;
    ensure!(
        claim
            .fields
            .get("predicate")
            .and_then(|v| v.as_str())
            .is_some_and(label)
            && claim.fields.values().all(|v| v.is_string())
            && argument.fields.iter().all(|(name, value)| {
                matches!(name.as_str(), "method" | "origin") && value.as_str().is_some_and(label)
            }),
        Invalid
    );
    let mut bindings = Bindings::new(argument)?;
    bindings.one("claim")?;
    ensure!(bindings.one(RULE_ROLE)? == rule, Invalid);
    let inputs = bindings.take("input");
    bindings.finish()?;
    let result = engine.apply(rule, inputs, 0)?;
    Ok(engine.finish(result))
}
