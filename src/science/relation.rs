//! A relation interprets an existing directed edge. Matching it never creates
//! an edge, an authority, a scientific warrant or a new access grant.
use super::{Bindings, Document, Documents, Engine, Id, Inputs, Kind, Problem::*, Type, label};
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
            let definition = engine.definition(id, depth)?;
            let p = definition.function()?;
            ensure!(
                p.signature.parameters_for(None)?.len() == self.arguments.len(),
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
        self.matches_with_units(engine, from, role, qualifier, to, |_, id| {
            Err(Unavailable(id).into())
        })
    }

    fn matches_with_units(
        &self,
        engine: &mut Engine<'_>,
        from: &Document,
        role: &str,
        qualifier: &str,
        to: &Document,
        mut load_unit: impl FnMut(&mut Engine<'_>, Id) -> Result<()>,
    ) -> Result<bool> {
        engine.spend(1)?;
        if self.role != role || self.from != from.kind || self.to != to.kind {
            return Ok(false);
        }
        let Some(id) = self.condition else {
            return Ok(true);
        };
        let function = engine.definition(id, 0)?;
        let program = function.function()?;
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
                        let unit = doc.one("unit").context(Invalid)?;
                        if !engine.types.contains_key(&unit) && !engine.docs.contains_key(&unit) {
                            load_unit(engine, unit)?;
                        }
                        let value =
                            engine.normalize(unit, doc.field("value").context(Invalid)?, 0)?;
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
        engine.run(program, &args, 0, None)?.truth()
    }
}

impl Type {
    fn relation(&self) -> Result<&Relation> {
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
            let definition = self.definition(id, 0)?;
            let relation = definition.relation()?;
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
        let definition = self.definition(id, 0)?;
        let relation = definition.relation()?;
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
    policy: &'a Document,
    by_role: BTreeMap<String, Vec<(Id, Rc<Type>)>>,
}

impl<'a> Relations<'a> {
    pub fn new(
        docs: &'a Documents,
        policy: &'a Document,
        target: &'a Document,
        budget: usize,
    ) -> Result<Self> {
        let mut engine = Engine::new(
            Inputs {
                docs,
                read_blob: None,
            },
            policy,
            target,
            budget,
        )?;
        let mut by_role = BTreeMap::<_, Vec<_>>::new();
        for id in engine.grants.relations.clone() {
            let definition = engine.definition(id, 0)?;
            let role = definition.relation()?.role.clone();
            by_role.entry(role).or_default().push((id, definition));
        }
        Ok(Self {
            engine,
            policy,
            by_role,
        })
    }

    pub fn follows(&self, role: &str) -> bool {
        self.by_role.contains_key(role)
    }

    pub fn interpret(
        &mut self,
        id: Id,
        from: &Document,
        edge: &Link,
        to: &Document,
        mut load: impl FnMut(Id, usize) -> Result<Documents>,
        mut emit: impl FnMut(RelationMatch),
    ) -> Result<()> {
        // A question starts with just the relation definitions. Resolve a
        // candidate's own unit only when a condition reads its value. Do not
        // make unrelated definitions in the policy required inputs.
        let mut unit = |engine: &mut Engine<'_>, id: Id| {
            engine.spend(1)?;
            ensure!(engine.grants.definitions.contains(&id), Unadmitted(id));
            let remaining = engine.budget - engine.operations;
            let docs = load(id, remaining)?;
            let mut reader = Engine::new(
                Inputs {
                    docs: &docs,
                    read_blob: None,
                },
                self.policy,
                engine.target,
                remaining,
            )?;
            let result = reader.definition(id, 0);
            engine.spend(reader.operations)?;
            result?.unit()?;
            ensure!(
                engine.definitions.len()
                    + reader.definitions.difference(&engine.definitions).count()
                    <= super::MAX_ITEMS,
                Limit
            );
            engine.definitions.extend(reader.definitions);
            engine.types.extend(reader.types);
            Ok(())
        };
        let mut unknown = None;
        for (definition, spec) in self.by_role.get(&edge.role).into_iter().flatten() {
            let relation = spec.relation()?;
            let matched = relation.matches_with_units(
                &mut self.engine,
                from,
                &edge.role,
                &edge.qualifier,
                to,
                &mut unit,
            );
            match matched {
                Err(error) => {
                    if self.engine.operations == self.engine.budget {
                        return Err(error);
                    }
                    // One interpretation can lack data another does not need.
                    unknown = Some(error);
                }
                Ok(false) => (),
                Ok(true) => {
                    self.engine
                        .spend(edge.qualifier.len().div_ceil(super::MAX_TOKEN_BYTES))?;
                    emit(RelationMatch {
                        definition: *definition,
                        from: id,
                        to: edge.target,
                        role: edge.role.clone(),
                        qualifier: edge.qualifier.clone(),
                        meaning: relation.meaning.clone(),
                    });
                }
            }
        }
        unknown.map_or(Ok(()), Err)
    }
}
