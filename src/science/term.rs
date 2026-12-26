//! A datatype describes one family of constructors. Only the local "self"
//! slot is recursive, so the immutable definition graph stays acyclic.
use super::{
    Engine, Id, MAX_ARITY, MAX_DEPTH, MAX_ITEMS, MAX_TOKEN_BYTES,
    Problem::*,
    Value,
    definition::{Bindings, Named, Type, label},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Deserializer, de::Error};
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Constructors {
    constructors: BTreeMap<String, Vec<String>>,
    #[serde(default, deserialize_with = "tokens")]
    tokens: BTreeMap<String, Vec<u8>>,
}

// Only omission disables the source check. A malformed or incomplete
// encoding must never turn an exact comparison into an ordinary citation.
fn tokens<'de, D: Deserializer<'de>>(input: D) -> Result<BTreeMap<String, Vec<u8>>, D::Error> {
    let raw = BTreeMap::<String, String>::deserialize(input)?;
    if raw.is_empty() {
        return Err(D::Error::custom("empty token table"));
    }
    raw.into_iter()
        .map(|(name, token)| {
            if token.len() > MAX_TOKEN_BYTES * 2 || token.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(D::Error::custom("invalid token"));
            }
            Ok((name, hex::decode(token).map_err(D::Error::custom)?))
        })
        .collect()
}

pub(super) struct Datatype {
    constructors: BTreeMap<String, Vec<Id>>,
    tokens: BTreeMap<String, Vec<u8>>,
}

impl Datatype {
    pub fn encoded(&self) -> bool {
        !self.tokens.is_empty()
    }
}

impl Constructors {
    pub fn bind(
        self,
        id: Id,
        links: &mut Bindings<'_>,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<Datatype> {
        let Self {
            constructors,
            tokens,
        } = self;
        ensure!((1..=MAX_ITEMS).contains(&constructors.len()), Invalid);
        ensure!(
            tokens.is_empty() || tokens.keys().eq(constructors.keys()),
            Invalid
        );
        let components = links.take("component-type");
        let mut used = BTreeSet::new();
        let mut bound = BTreeMap::new();
        for (name, slots) in constructors {
            ensure!(label(&name) && slots.len() <= MAX_ARITY, Invalid);
            let mut types = Vec::new();
            for slot in slots {
                let kind = if slot == "self" {
                    id
                } else {
                    ensure!(label(&slot), Invalid);
                    let kind = *components.get(slot.as_str()).context(Invalid)?;
                    if used.insert(slot) {
                        let component = engine.definition(kind, depth)?;
                        component.data_type()?;
                        ensure!(
                            tokens.is_empty()
                                || matches!(&*component, Type::Datatype(t) if t.encoded()),
                            Incompatible
                        );
                    }
                    kind
                };
                types.push(kind);
            }
            bound.insert(name, types);
        }
        ensure!(used.len() == components.len(), Invalid);
        Ok(Datatype {
            constructors: bound,
            tokens,
        })
    }
}

impl Value {
    // Count expanded occurrences, even when two slots share the same allocation.
    pub(super) fn count_nodes(&self, depth: usize, remaining: &mut usize) -> Result<()> {
        ensure!(depth <= MAX_DEPTH, Depth);
        *remaining = remaining.checked_sub(1).context(Limit)?;
        if let Self::Term { args, .. } = self {
            for arg in args.iter() {
                arg.count_nodes(depth + 1, remaining)?;
            }
        }
        Ok(())
    }
}

impl Engine<'_> {
    /// The evidence walk already resolved the source under the selected access
    /// grant. Compare its entire content ID without a second read or host I/O.
    pub(super) fn match_source(&mut self, id: Id, source: Id, term: &Value) -> Result<()> {
        let mut bytes = Vec::new();
        let mut pending = vec![term];
        while let Some(node) = pending.pop() {
            let Value::Term {
                schema,
                constructor,
                args,
            } = node
            else {
                bail!(Incompatible)
            };
            let Type::Datatype(datatype) = &*self.types[schema] else {
                bail!(Incompatible)
            };
            let token = datatype.tokens.get(constructor).context(Invalid)?;
            bytes.extend_from_slice(token);
            self.spend(1 + token.len())?;
            pending.extend(args.iter().rev());
        }
        ensure!(Id::blob(&bytes) == source, SourceMismatch(id));
        self.matched_source_bytes.insert(id);
        Ok(())
    }

    pub(super) fn same(&mut self, left: &Value, right: &Value) -> Result<bool> {
        ensure!(left.kind() == right.kind(), Incompatible);
        if matches!(left, Value::Term { .. }) {
            let mut remaining = MAX_ITEMS;
            left.count_nodes(0, &mut remaining)?;
            self.spend(MAX_ITEMS - remaining)?;
        }
        Ok(left == right)
    }

    /// Resolve the tag and all its operand types before interpreting the children.
    pub(super) fn constructor<'a>(
        &self,
        schema: Id,
        term: &'a Json,
    ) -> Result<(&'a str, &'a [Json], Vec<Id>)> {
        let Type::Datatype(datatype) = &**self.types.get(&schema).context(Invalid)? else {
            bail!(Incompatible)
        };
        let (tag, args) = term
            .as_array()
            .and_then(|a| a.split_first())
            .context(Invalid)?;
        let name = tag.as_str().context(Invalid)?;
        let kinds = datatype.constructors.get(name).context(Incompatible)?;
        ensure!(kinds.len() == args.len(), Incompatible);
        Ok((name, args, kinds.clone()))
    }

    pub(super) fn construct(&mut self, schema: Id, name: &str, args: Vec<Value>) -> Result<Value> {
        let value = Value::Term {
            schema,
            constructor: name.to_owned(),
            args: args.into(),
        };
        let mut remaining = MAX_ITEMS;
        value.count_nodes(0, &mut remaining)?;
        self.spend(MAX_ITEMS - remaining)?;
        Ok(value)
    }

    /// An assumption or a proof goal is closed. It cannot pick up a value
    /// supplied by the proof or the evaluator.
    pub(super) fn literal(&mut self, schema: Id, term: &Json) -> Result<Value> {
        self.read_term(schema, term, &mut BTreeMap::new(), 0)
    }

    pub(super) fn observed_term(
        &mut self,
        schema: Id,
        term: &Json,
        inputs: Named<'_>,
        depth: usize,
    ) -> Result<Value> {
        let mut values = BTreeMap::new();
        for (name, id) in inputs {
            ensure!(label(name), Invalid);
            values.insert(name, self.data(id, depth)?);
        }
        let value = self.read_term(schema, term, &mut values, 0)?;
        ensure!(values.is_empty(), Invalid);
        Ok(value)
    }

    fn read_term(
        &mut self,
        schema: Id,
        term: &Json,
        inputs: &mut BTreeMap<&str, Value>,
        depth: usize,
    ) -> Result<Value> {
        ensure!(depth <= MAX_DEPTH, Depth);
        if depth > 0
            && let Some(name) = term.as_str()
        {
            let value = inputs.remove(name).context(Invalid)?;
            ensure!(value.kind() == Some(schema), Incompatible);
            return Ok(value);
        }
        let (name, args, kinds) = self.constructor(schema, term)?;
        let operands = args
            .iter()
            .zip(kinds)
            .map(|(arg, kind)| self.read_term(kind, arg, inputs, depth + 1))
            .collect::<Result<_>>()?;
        self.construct(schema, name, operands)
    }
}
