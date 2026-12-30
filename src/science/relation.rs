//! A relation interprets an existing directed edge. Matching it never creates
//! an edge, an authority, a scientific warrant or a new access grant.
use super::source::SourceReader;
use super::{
    Bindings, Documents, Engine, Fraction, Problem::*, Type, Value, check_record, check_type,
    definition::Binder, label,
};
use crate::prelude::*;
use crate::store::{InventoryBudgetExceeded, InventoryReader, ReadBudget};
use serde_json::Value as Json;
use std::rc::Rc;

impl Document {
    /// Incomplete paths must not publish the identity of a private ancestor.
    pub(crate) fn contextual_relation(&self) -> bool {
        self.kind == Kind::Profile
            && self.scope == super::SCOPE
            && self
                .fields
                .get("definition")
                .is_some_and(|body| body["type"] == "relation")
            && matches!(self.structured_field("definition"), Ok(super::definition::Definition::Relation(r))
                if r.arguments.iter().any(|op| matches!(op, Operand::Overlap { .. } | Operand::ContextField { .. })))
    }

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
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Operand {
    Qualifier,
    FromField(String),
    ToField(String),
    ContextField {
        path: RelationPath,
        kind: Kind,
        field: String,
    },
    Overlap {
        left: RelationPath,
        right: RelationPath,
        shared: String,
        disjoint: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum RelationEndpoint {
    From,
    To,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelationPath {
    side: RelationEndpoint,
    roles: Vec<String>,
    /// An independent snapshot link on the endpoint, restricting terminal evidence.
    at: Option<String>,
}

impl RelationPath {
    fn check(&self, engine: &mut Engine<'_>) -> Result<()> {
        ensure!(engine.meter.depth.permits(self.roles.len()), Depth);
        check_record(!self.roles.is_empty() && self.roles.iter().chain(&self.at).all(|s| label(s)))
    }

    fn follow(
        &self,
        engine: &mut Engine<'_>,
        from: &Document,
        to: &Document,
        source: &mut Option<UnitSource<'_, '_>>,
    ) -> Result<(IdSet, Option<Document>)> {
        let start = match self.side {
            RelationEndpoint::From => from,
            RelationEndpoint::To => to,
        };
        let collect =
            |engine: &mut Engine<'_>, doc: &Document, role: &str, ids: &mut IdSet| -> Result<()> {
                check_record(doc.is_premise(role))?;
                ensure!(doc.inputs.len() <= super::MAX_LINKS, Limit);
                engine.spend(1 + doc.inputs.len())?;
                ensure!(doc.has_role(role), MissingContext);
                ids.extend(doc.roles(role));
                ensure!(ids.len() <= super::MAX_ITEMS, Limit);
                Ok(())
            };
        let mut ids = IdSet::new();
        collect(engine, start, &self.roles[0], &mut ids)?;
        let at = self
            .at
            .as_ref()
            .map(|role| {
                check_record(start.is_premise(role))?;
                start
                    .unqualified(role)
                    .ok()
                    .flatten()
                    .context(MissingContext)
            })
            .transpose()?;
        // Never conclude disjointness from a partial frontier, even if a
        // different branch of this same path was successfully interpreted.
        for role in &self.roles[1..] {
            let mut next = IdSet::new();
            for id in ids {
                let record = engine
                    .context_record(id, None, source)?
                    .context(MissingContext)?;
                ensure!(record.scope == start.scope, OutsideScope);
                collect(engine, &record, role, &mut next)?;
            }
            ids = next;
        }
        let mut single = None;
        for &id in &ids {
            let doc = engine.context_record(id, at, source)?;
            ensure!(
                doc.as_ref().is_none_or(|d| d.scope == start.scope),
                OutsideScope
            );
            if ids.len() == 1 {
                single = doc;
            }
        }
        Ok((ids, single))
    }
}

type UnitSource<'a, 'db> = (&'a InventoryReader<'db>, &'a mut ReadBudget);

impl Relation {
    pub fn bind(mut self, ctx: &mut Binder<'_, '_>) -> Result<Self> {
        check_record(
            label(&self.role)
                && label(&self.meaning)
                && ctx.engine.meter.arity.permits(self.arguments.len()),
        )?;
        if !self.arguments.is_empty() {
            let p = ctx.named("when", "")?.1.function()?;
            let parameters = p.signature.parameters_for(None)?;
            check_type(parameters.len() == self.arguments.len())?;
            for (op, (_, ty)) in self.arguments.iter().zip(parameters) {
                match op {
                    Operand::Qualifier => {
                        check_type(matches!(ctx.engine.types[ty], Type::Vocabulary(_)))?
                    }
                    Operand::Overlap {
                        left,
                        right,
                        shared,
                        disjoint,
                    } => {
                        check_record(shared != disjoint)?;
                        ctx.engine.types[ty].check_symbol(shared)?;
                        ctx.engine.types[ty].check_symbol(disjoint)?;
                        left.check(ctx.engine)?;
                        right.check(ctx.engine)?;
                    }
                    Operand::ContextField { path, field, .. } => {
                        check_record(label(field))?;
                        path.check(ctx.engine)?;
                    }
                    _ => {}
                }
            }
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
            let context;
            let (doc, key) = match operand {
                Operand::ContextField { path, kind, field } => {
                    context = path
                        .follow(engine, from, to, &mut source)?
                        .1
                        .context(MissingContext)?;
                    check_type(context.kind == *kind)?;
                    (&context, field)
                }
                Operand::Overlap {
                    left,
                    right,
                    shared,
                    disjoint,
                } => {
                    let a = left.follow(engine, from, to, &mut source)?.0;
                    let b = right.follow(engine, from, to, &mut source)?.0;
                    engine.spend(1)?;
                    args.push(
                        engine.symbol(*kind, if a.is_disjoint(&b) { disjoint } else { shared })?,
                    );
                    continue;
                }
                Operand::FromField(key) => (from, key),
                Operand::ToField(key) => (to, key),
                Operand::Qualifier => {
                    check_record(label(qualifier))?;
                    args.push(engine.reported(*kind, &Json::String(qualifier.into()), 0)?);
                    continue;
                }
            };
            args.push(
                if key == "value" && doc.kind == Kind::Occurrence && doc.has_role("unit") {
                    // Both the field and the unit definition incur a cost.
                    engine.spend(1)?;
                    let unit = doc.one("unit").context(Invalid)?;
                    let number = doc.field("value").context(Invalid)?;
                    let value = engine.relation_value(unit, number, source.as_mut())?;
                    check_type(value.kind() == Some(*kind))?;
                    value
                } else {
                    engine.reported(*kind, doc.fields.get(key).context(Invalid)?, 0)?
                },
            );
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
    fn context_record(
        &mut self,
        id: Id,
        at: Option<Id>,
        source: &mut Option<UnitSource<'_, '_>>,
    ) -> Result<Option<Document>> {
        self.spend(1)?;
        let mut left = self.remaining();
        let result = match source {
            Some(reader) => reader.relation_input(id, at, &mut left),
            None => self
                .reader
                .as_deref_mut()
                .context(MissingContext)?
                .relation_input(id, at, &mut left),
        };
        self.spend(self.remaining() - left)?;
        result.map_err(|error| {
            if error.is::<InventoryBudgetExceeded>() || error.is::<super::Problem>() {
                error
            } else {
                MissingContext.into()
            }
        })
    }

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
