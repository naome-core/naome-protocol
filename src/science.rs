//! Scientific definitions live in ordinary research records. Computation checks
//! the declared relationships between reported values. Only an assessment also
//! considers notices, the evidence horizon and other arguments.
//!
//! Use `Archive::document` or `nao put` for authoring. See the scientific
//! assessment specification for the record and instruction vocabulary.
mod definition;
mod evaluator;
mod number;
mod program;
mod term;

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
    sync::Arc,
};

pub const SCOPE: &str = "science-definition/1";
pub const METHOD: &str = "defined-rule";
pub const RULE_ROLE: &str = "science-rule";
pub const ADMISSION_ROLE: &str = "admit-definition";
pub const GOAL_PREDICATE: &str = "derivable";
pub const MAX_DEPTH: usize = 16;
pub const MAX_STEPS: usize = 256;
pub const MAX_ITEMS: usize = 1024;
pub const MAX_ARITY: usize = 32;
pub const MAX_TOKEN_BYTES: usize = 256;
/// Bound the fully expanded terms in a calculation, including its derivations.
pub const MAX_RESULT_NODES: usize = 8192;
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
    NoCase(Id),
    SourceMismatch(Id),
    ConclusionMismatch,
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
            NoCase(_) => "no_matching_case",
            SourceMismatch(_) => "source_bytes_mismatch",
            ConclusionMismatch => "conclusion_mismatch",
            Budget => "science_budget_exhausted",
            Depth => "science_depth_limit",
            Limit => "science_limit",
        }
    }
    pub fn input(self) -> Option<Id> {
        match self {
            InvalidDefinition(id)
            | Unavailable(id)
            | Unadmitted(id)
            | NoCase(id)
            | SourceMismatch(id) => Some(id),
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
/// Groups retain their record identity. Terms have structural equality and
/// share immutable subtrees during evaluation.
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
    Term {
        schema: Id,
        constructor: String,
        args: Arc<[Value]>,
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
            Self::Group { schema, .. } | Self::Term { schema, .. } => Some(*schema),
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
    fn truth(&self) -> Result<bool> {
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
    /// Admitted premises read while evaluating guards and selected results.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub assumptions: BTreeSet<Id>,
    pub derivations: BTreeMap<Id, Value>,
    /// Each pair identifies the citing occurrence and its original source.
    pub sources: BTreeSet<(Id, Id)>,
    /// Occurrences whose token expansion matched the complete cited blob.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub matched_source_bytes: BTreeSet<Id>,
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
    assumptions: BTreeSet<Id>,
    values: BTreeMap<Id, Value>,
    sources: BTreeSet<(Id, Id)>,
    matched_source_bytes: BTreeSet<Id>,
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
            assumptions: BTreeSet::new(),
            values: BTreeMap::new(),
            sources: BTreeSet::new(),
            matched_source_bytes: BTreeSet::new(),
            budget,
            operations: 0,
        })
    }

    fn charge(&mut self, depth: usize) -> Result<()> {
        ensure!(depth <= MAX_DEPTH, Depth);
        self.spend(1)
    }

    fn spend(&mut self, units: usize) -> Result<()> {
        ensure!(units <= self.budget - self.operations, Budget);
        self.operations += units;
        Ok(())
    }

    fn document(&self, id: Id) -> Result<&'a Document> {
        self.docs.get(&id).context(Unavailable(id))
    }

    fn finish(self, value: Value) -> Result<Calculation> {
        let derivations: BTreeMap<_, _> = self
            .values
            .into_iter()
            .filter(|(id, _)| self.docs[id].kind == Kind::Derivation)
            .collect();
        let mut remaining = MAX_RESULT_NODES;
        for result in derivations.values().chain([&value]) {
            if matches!(result, Value::Term { .. }) {
                result.count_nodes(0, &mut remaining)?;
            }
        }
        Ok(Calculation {
            value,
            definitions: self.types.into_keys().collect(),
            assumptions: self.assumptions,
            derivations,
            sources: self.sources,
            matched_source_bytes: self.matched_source_bytes,
            operations: self.operations,
        })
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
                    Type::Datatype(datatype) => {
                        let source = self.cite(id, doc, &mut links)?;
                        let term = doc.fields.get("value").context(Invalid)?;
                        let value =
                            self.observed_term(schema, term, links.take("input"), depth + 1)?;
                        if datatype.encoded() {
                            self.match_source(id, source, &value)?;
                        }
                        value
                    }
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

    fn cite(&mut self, id: Id, doc: &Document, links: &mut Bindings<'_>) -> Result<Id> {
        ensure!(doc.fields.len() == 1, Invalid);
        let source = links.source()?;
        self.sources.insert((id, source));
        Ok(source)
    }
}

impl Archive {
    /// Record the receiver's explicit choice of definitions and assumptions, with no implied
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
            engine.finish(result)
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
) -> Result<(Calculation, bool)> {
    let mut engine = Engine::new(docs, policy, claim, budget)?;
    let rule = claim.one(RULE_ROLE).context(Invalid)?;
    let predicate = claim
        .fields
        .get("predicate")
        .and_then(|v| v.as_str())
        .context(Invalid)?;
    let goal = claim.fields.get("goal");
    if predicate == GOAL_PREDICATE {
        ensure!(
            claim.fields.len() == 2 && goal.is_some_and(|v| v.is_array()),
            Invalid
        );
    } else {
        ensure!(
            label(predicate) && goal.is_none() && claim.fields.values().all(|v| v.is_string()),
            Invalid
        );
    }
    ensure!(
        argument.fields.iter().all(|(name, value)| {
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
    let verdict = if let Some(goal) = goal {
        let Value::Term { schema, .. } = &result else {
            bail!(Incompatible)
        };
        let expected = engine.literal(*schema, goal)?;
        ensure!(engine.same(&result, &expected)?, ConclusionMismatch);
        true
    } else {
        result.truth()?
    };
    Ok((engine.finish(result)?, verdict))
}
