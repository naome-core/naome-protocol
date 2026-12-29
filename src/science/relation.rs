//! A relation interprets an existing directed edge. Matching it never creates
//! an edge, an authority, a scientific warrant or a new access grant.
use super::{
    Bindings, Document, Documents, Engine, Fraction, Id, Inputs, Kind, Problem::*, Type, Value,
    label,
};
use crate::profile::Link;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

impl Document {
    /// Only explicit imports carry the other study's notices into a
    /// calculation. An unrelated edge on the same record is not an import.
    pub(crate) fn study_imports(&self, docs: &Documents, roots: &mut BTreeSet<Id>) {
        if !matches!(
            self.kind,
            Kind::Argument | Kind::Occurrence | Kind::Derivation | Kind::Mapping
        ) {
            return;
        }
        let mut roles: BTreeSet<_> = self
            .inputs
            .iter()
            .filter(|edge| edge.role == "relation-type")
            .map(|edge| edge.qualifier.clone())
            .collect();
        if self.kind == Kind::Mapping {
            roles.insert("source-value".into());
        }
        if self.kind == Kind::Argument
            && self.text_field("method") == Some(super::METHOD)
            && let Ok(rule) = self.one(super::RULE_ROLE)
            && let Some(profile) = docs.get(&rule)
            && profile.roles("relation").next().is_some()
            && let Ok(super::definition::Definition::Rule(rule)) =
                profile.structured_field("definition")
        {
            roles.extend(rule.relation_roles().map(str::to_owned));
        }
        if !roles.is_empty() {
            roots.extend(
                self.inputs
                    .iter()
                    .filter(|edge| roles.contains(edge.role.as_str()))
                    .map(|edge| edge.target),
            );
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Relation {
    role: String,
    from: Kind,
    to: Kind,
    meaning: String,
    #[serde(default)]
    arguments: Vec<Operand>,
    #[serde(skip)]
    condition: Option<Id>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operand {
    Qualifier,
    FromField(String),
    ToField(String),
}

impl Relation {
    pub fn bind(
        mut self,
        links: &mut Bindings<'_>,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<Self> {
        ensure!(
            label(&self.role)
                && label(&self.meaning)
                && self.arguments.len() <= engine.grants.limits.arity,
            Invalid
        );
        if !self.arguments.is_empty() {
            let id = links.one("when")?;
            let p = engine.function(id, depth)?;
            let parameters = p.signature.parameters_for(None)?;
            ensure!(
                parameters.len() == self.arguments.len()
                    && self
                        .arguments
                        .iter()
                        .zip(parameters)
                        .all(|(op, (_, ty))| !matches!(op, Operand::Qualifier)
                            || matches!(engine.types[ty], Type::Vocabulary(_))),
                Incompatible
            );
            self.condition = Some(id);
        }
        Ok(self)
    }

    fn matches(
        &self,
        engine: &mut Engine<'_>,
        from: &Document,
        role: &str,
        qualifier: &str,
        to: &Document,
    ) -> Result<bool> {
        self.matches_with_units(engine, from, role, qualifier, to, |engine, id, n| {
            engine.normalize(id, n, 0)
        })
    }

    fn matches_with_units(
        &self,
        engine: &mut Engine<'_>,
        from: &Document,
        role: &str,
        qualifier: &str,
        to: &Document,
        mut normalize: impl FnMut(&mut Engine<'_>, Id, Fraction) -> Result<Value>,
    ) -> Result<bool> {
        engine.spend(1)?;
        if self.role != role || self.from != from.kind || self.to != to.kind {
            return Ok(false);
        }
        let Some(id) = self.condition else {
            return Ok(true);
        };
        let program = engine.function(id, 0)?;
        let mut args = Vec::new();
        for (operand, (_, kind)) in self.arguments.iter().zip(&program.signature.parameters) {
            let literal;
            let field = match operand {
                Operand::FromField(key) | Operand::ToField(key) => {
                    let doc = if matches!(operand, Operand::FromField(_)) {
                        from
                    } else {
                        to
                    };
                    if key == "value"
                        && doc.kind == Kind::Occurrence
                        && doc.roles("unit").next().is_some()
                    {
                        // This branch decodes the field instead of reported().
                        // The visited node and its definition are separate costs.
                        engine.spend(1)?;
                        let unit = doc.one("unit").context(Invalid)?;
                        let number = doc.field("value").context(Invalid)?;
                        let value = normalize(engine, unit, number)?;
                        ensure!(value.kind() == Some(*kind), Incompatible);
                        args.push(value);
                        continue;
                    }
                    doc.fields.get(key).context(Invalid)?
                }
                Operand::Qualifier => {
                    ensure!(label(qualifier), Invalid);
                    literal = Json::String(qualifier.to_owned());
                    &literal
                }
            };
            args.push(engine.reported(*kind, field, 0)?);
        }
        engine.run(&program, &args, 0, None)?.truth()
    }
}

impl Type {
    fn relation(self) -> Result<Rc<Relation>> {
        let Type::Relation(relation) = self else {
            bail!(Incompatible)
        };
        Ok(relation)
    }
}

impl Engine<'_> {
    /// Strictly typed records can name an additional relation by definition.
    /// Ordinary computational operands retain their original meaning.
    pub(super) fn bind_relations(
        &mut self,
        doc: &Document,
        links: &mut Bindings<'_>,
    ) -> Result<()> {
        for (role, id) in links.take("relation-type") {
            ensure!(
                !matches!(
                    role,
                    "input"
                        | super::CLAIM_INPUT_ROLE
                        | "source-input"
                        | "claim"
                        | "reading"
                        | "argument"
                        | "method"
                        | "type"
                        | "unit"
                        | "item"
                        | "field"
                        | "source-value"
                        | "interpret"
                        | "execution-proof"
                        | "selector-profile"
                        | "relation-type"
                        | super::RULE_ROLE
                ),
                Invalid
            );
            ensure!(
                doc.inputs
                    .iter()
                    .filter(|e| e.role == role)
                    .all(|e| doc.is_premise(e)),
                Invalid
            );
            let relation = self.definition(id, 0)?.relation()?;
            let edges = links.take(role);
            ensure!(!edges.is_empty(), Invalid);
            for (qualifier, target) in edges {
                let to = self.document(target)?;
                ensure!(
                    relation.matches(self, doc, role, qualifier, to)?,
                    Prerequisite
                );
            }
        }
        Ok(())
    }

    pub(super) fn related(
        &mut self,
        id: Id,
        from: &Document,
        to: &Document,
        target: Id,
    ) -> Result<bool> {
        let relation = self.definition(id, 0)?.relation()?;
        ensure!(
            from.kind == relation.from && to.kind == relation.to,
            Incompatible
        );
        let mut unknown = None;
        for edge in from
            .inputs
            .iter()
            .filter(|e| e.target == target && e.role == relation.role)
        {
            match relation.matches(self, from, &edge.role, &edge.qualifier, to) {
                Ok(true) => return Ok(true),
                Ok(false) => (),
                // A failed candidate is inconclusive. An exhausted allowance
                // invalidates this entire calculation, including later edges.
                Err(error)
                    if matches!(
                        error.downcast_ref::<super::Problem>(),
                        Some(
                            Budget
                                | ByteBudget(_)
                                | MachineLimit(_)
                                | ModuleLimit(_)
                                | ModuleMemory(_)
                                | Depth
                                | Limit
                        )
                    ) =>
                {
                    return Err(error);
                }
                Err(error) => unknown = Some(error),
            }
        }
        // One witness establishes existence. A negative result needs every
        // candidate to have been checked, independent of edge order.
        unknown.map_or(Ok(false), Err)
    }
}

/// One verified structural match, interpreted under the selected recipient policy.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct RelationMatch {
    pub definition: Id,
    pub from: Id,
    pub to: Id,
    pub role: String,
    pub qualifier: String,
    pub meaning: String,
}

pub(crate) struct Relations<'a> {
    engine: Engine<'a>,
    by_role: BTreeMap<String, Vec<(Id, Rc<Relation>)>>,
}

impl<'a> Relations<'a> {
    pub fn new(
        docs: &'a Documents,
        policy: &Document,
        target: &'a Document,
        budget: usize,
    ) -> Result<Self> {
        let grants = super::Grants::read(policy)?;
        let mut engine = Engine::new(
            Inputs { docs, reader: None },
            grants.clone(),
            target,
            budget,
        );
        let mut by_role = BTreeMap::<_, Vec<_>>::new();
        for &id in &grants.relations {
            let relation = engine.definition(id, 0)?.relation()?;
            by_role
                .entry(relation.role.clone())
                .or_default()
                .push((id, relation));
        }
        Ok(Self { engine, by_role })
    }

    pub fn follows(&self, role: &str) -> bool {
        self.by_role.contains_key(role)
    }

    pub fn operations(&self) -> usize {
        self.engine.trace.operations
    }

    pub fn interpret(
        &mut self,
        id: Id,
        from: &Document,
        edge: &Link,
        to: &Document,
        mut load: impl FnMut(Id, usize) -> Result<Documents>,
        mut emit: impl FnMut(Result<RelationMatch>),
    ) {
        // A question starts with just the relation definitions. Resolve a
        // candidate's own unit only when a condition reads its value. Do not
        // make unrelated definitions in the policy required inputs.
        let mut normalize = |engine: &mut Engine<'_>, id: Id, number| {
            if engine.remaining() == 0
                || engine.types.contains_key(&id)
                || engine.docs.contains_key(&id)
                || !engine.grants.definitions.contains(&id)
            {
                return engine.normalize(id, number, 0);
            }
            // Bound the premise walk separately from the shared interpreter.
            // A failed read still costs one definition request.
            let docs = match load(id, engine.budget) {
                Ok(docs) => docs,
                Err(error) => {
                    engine.spend(1)?;
                    return Err(error);
                }
            };
            let mut reader = Engine::new(
                Inputs {
                    docs: &docs,
                    reader: None,
                },
                engine.grants.clone(),
                engine.target,
                engine.budget,
            );
            // Only the borrowed source graph changes. Reuse successful
            // bindings and keep the counters even on a failed candidate.
            reader.types = std::mem::take(&mut engine.types);
            reader.inspected_only = std::mem::take(&mut engine.inspected_only);
            std::mem::swap(&mut engine.trace, &mut reader.trace);
            let result = reader.normalize(id, number, 0);
            engine.types = reader.types;
            engine.inspected_only = reader.inspected_only;
            engine.trace = reader.trace;
            result
        };
        for (definition, relation) in self.by_role.get(&edge.role).into_iter().flatten() {
            let matched = relation.matches_with_units(
                &mut self.engine,
                from,
                &edge.role,
                &edge.qualifier,
                to,
                &mut normalize,
            );
            match matched {
                Err(error) => {
                    // Report every failed interpretation. Another definition
                    // can match the same edge without using the missing data.
                    emit(Err(error));
                    if self.engine.remaining() == 0 {
                        break;
                    }
                }
                Ok(false) => (),
                Ok(true) => {
                    if let Err(error) = self
                        .engine
                        .spend(edge.qualifier.len().div_ceil(super::MAX_TOKEN_BYTES))
                    {
                        emit(Err(error));
                        break;
                    }
                    emit(Ok(RelationMatch {
                        definition: *definition,
                        from: id,
                        to: edge.target,
                        role: edge.role.clone(),
                        qualifier: edge.qualifier.clone(),
                        meaning: relation.meaning.clone(),
                    }));
                }
            }
        }
    }
}
