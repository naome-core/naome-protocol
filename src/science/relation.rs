//! A relation interprets an existing directed edge. Matching it never creates
//! an edge, an authority, a scientific warrant or a new access grant.
use super::{
    Bindings, Documents, Engine, Fraction, Problem::*, Type, Value, check_record, check_type, label,
};
use crate::prelude::*;
use crate::store::{InventoryReader, ReadBudget};
use serde_json::Value as Json;
use std::rc::Rc;

impl Document {
    /// Only explicit imports carry the other study's notices into a
    /// calculation. An unrelated edge on the same record is not an import.
    pub(crate) fn study_imports(&self, docs: &Documents, roots: &mut IdSet) {
        if !matches!(
            self.kind,
            Kind::Argument | Kind::Occurrence | Kind::Derivation | Kind::Mapping
        ) {
            return;
        }
        let mut roles: BTreeSet<_> = self
            .links("relation-type")
            .map(|edge| edge.qualifier.clone())
            .collect();
        if self.kind == Kind::Mapping {
            roles.insert("source-value".into());
        }
        if self.kind == Kind::Argument
            && self.text_field("method") == Some(super::METHOD)
            && let Ok(rule) = self.one(super::RULE_ROLE)
            && let Some(profile) = docs.get(&rule)
            && profile.has_role("relation")
            && let Ok(super::definition::Definition::Rule(rule)) =
                profile.structured_field("definition")
        {
            rule.extend_relation_roles(&mut roles);
        }
        if roles.is_empty() {
            return;
        }
        for edge in &self.inputs {
            if roles.contains(&edge.role) {
                roots.insert(edge.target);
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Relation {
    pub(super) role: String,
    from: Kind,
    to: Kind,
    meaning: String,
    #[serde(default)]
    arguments: Vec<Operand>,
    #[serde(skip)]
    condition: Option<Rc<super::program::Program>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operand {
    Qualifier,
    FromField(String),
    ToField(String),
}

type UnitSource<'a, 'db> = (&'a InventoryReader<'db>, &'a mut ReadBudget);

impl Relation {
    pub fn bind(
        mut self,
        links: &mut Bindings<'_>,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<Self> {
        check_record(
            label(&self.role)
                && label(&self.meaning)
                && engine.meter.arity.permits(self.arguments.len()),
        )?;
        if !self.arguments.is_empty() {
            let id = links.one("when")?;
            let p = engine.function(id, depth)?;
            let parameters = p.signature.parameters_for(None)?;
            check_type(
                parameters.len() == self.arguments.len()
                    && self.arguments.iter().zip(parameters).all(|(op, (_, ty))| {
                        !matches!(op, Operand::Qualifier)
                            || matches!(engine.types[ty], Type::Vocabulary(_))
                    }),
            )?;
            self.condition = Some(p);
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
        mut source: Option<UnitSource<'_, '_>>,
    ) -> Result<bool> {
        engine.spend(1)?;
        if self.role != role || self.from != from.kind || self.to != to.kind {
            return Ok(false);
        }
        let Some(program) = &self.condition else {
            return Ok(true);
        };
        engine.request_definition(program.id, 0, false)?;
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
                    if key == "value" && doc.kind == Kind::Occurrence && doc.has_role("unit") {
                        // This branch decodes the field instead of reported().
                        // The visited node and its definition are separate costs.
                        engine.spend(1)?;
                        let unit = doc.one("unit").context(Invalid)?;
                        let number = doc.field("value").context(Invalid)?;
                        let value = engine.relation_value(unit, number, source.as_mut())?;
                        check_type(value.kind() == Some(*kind))?;
                        args.push(value);
                        continue;
                    }
                    doc.fields.get(key).context(Invalid)?
                }
                Operand::Qualifier => {
                    check_record(label(qualifier))?;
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
    pub(super) fn relation(self) -> Result<Rc<Relation>> {
        let Type::Relation(relation) = self else {
            bail!(Incompatible)
        };
        Ok(relation)
    }
}

impl Engine<'_> {
    /// Question navigation loads a unit on first use. Admitted programs
    /// already have their complete operand graph at the selected horizon.
    fn relation_value(
        &mut self,
        id: Id,
        number: Fraction,
        source: Option<&mut UnitSource<'_, '_>>,
    ) -> Result<Value> {
        let Some((view, bytes)) = source.filter(|_| {
            self.remaining() > 0
                && !self.types.contains_key(&id)
                && !self.docs.contains_key(&id)
                && self.grants.definitions.contains(&id)
        }) else {
            return self.normalize(id, number, 0);
        };
        let docs = match super::load_inputs(view, &[id], self.budget, bytes) {
            Ok(docs) => docs,
            Err(error) => {
                self.spend(1)?;
                return Err(error);
            }
        };
        let mut reader = Engine::new(&docs, self.grants.clone(), self.target, self.budget);
        // Only the borrowed source graph changes. Reuse successful
        // bindings and keep the counters even on a failed candidate.
        reader.types = std::mem::take(&mut self.types);
        reader.inspected_only = std::mem::take(&mut self.inspected_only);
        std::mem::swap(&mut self.trace, &mut reader.trace);
        let result = reader.normalize(id, number, 0);
        self.types = reader.types;
        self.inspected_only = reader.inspected_only;
        self.trace = reader.trace;
        result
    }

    /// Strictly typed records can name an additional relation by definition.
    /// Ordinary computational operands retain their original meaning.
    pub(super) fn bind_relations(
        &mut self,
        doc: &Document,
        links: &mut Bindings<'_>,
    ) -> Result<()> {
        let declarations = links.take("relation-type");
        for (&role, &id) in &declarations {
            check_record(!matches!(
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
            ))?;
            check_record(!links.contains(role) || doc.is_premise(role))?;
            let relation = self.definition(id, 0)?.relation()?;
            let edges = links.take(role);
            check_record(!edges.is_empty())?;
            for (qualifier, target) in edges {
                let to = self.document(target)?;
                ensure!(
                    relation.matches(self, doc, role, qualifier, to, None)?,
                    Prerequisite
                );
            }
        }
        links.relations = declarations;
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
        check_type(from.kind == relation.from && to.kind == relation.to)?;
        let mut unknown = None;
        for edge in from
            .inputs
            .iter()
            .filter(|e| e.target == target && e.role == relation.role)
        {
            match relation.matches(self, from, &edge.role, &edge.qualifier, to, None) {
                Ok(true) => return Ok(true),
                Ok(false) => (),
                Err(error)
                    if error
                        .downcast_ref::<super::Problem>()
                        .is_some_and(|p| p.kind().is_limit()) =>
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
        let mut engine = Engine::new(docs, grants.clone(), target, budget);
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
        source: UnitSource<'_, '_>,
        mut emit: impl FnMut(Result<RelationMatch>),
    ) {
        for (definition, relation) in self.by_role.get(&edge.role).into_iter().flatten() {
            let matched = relation.matches(
                &mut self.engine,
                from,
                &edge.role,
                &edge.qualifier,
                to,
                Some((source.0, source.1)),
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
