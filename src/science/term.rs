//! A datatype describes one family of constructors. Only the local "self"
//! slot is recursive, so the immutable definition graph stays acyclic.
use super::{
    Document, Engine, Id, MAX_ITEMS, MAX_TOKEN_BYTES,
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
    pub(super) fn slots(&self, name: &str) -> Result<&[Id]> {
        Ok(self.constructors.get(name).context(Incompatible)?)
    }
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
            ensure!(
                label(&name) && slots.len() <= engine.grants.limits.arity,
                Invalid
            );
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
    fn size(&self, depth: usize) -> Result<usize> {
        let mut remaining = MAX_ITEMS;
        self.count_nodes(depth, &mut remaining)?;
        Ok(MAX_ITEMS - remaining)
    }

    // Count expanded occurrences, even when two slots share the same allocation.
    pub(super) fn count_nodes(&self, depth: usize, remaining: &mut usize) -> Result<()> {
        // Charge shared binary leaves at each position where they will be serialized.
        let nodes = match self {
            Self::Bytes { data, .. } | Self::Json { data, .. } => data.len().div_ceil(1024).max(1),
            _ => 1,
        };
        *remaining = remaining.checked_sub(nodes).context(Limit)?;
        if let Self::Term { args, .. } = self {
            for arg in args.iter() {
                arg.count_nodes(depth.checked_sub(1).context(Depth)?, remaining)?;
            }
        }
        Ok(())
    }
}

impl Engine<'_> {
    pub(super) fn match_source(
        &mut self,
        id: Id,
        doc: &Document,
        source: Id,
        term: &Value,
    ) -> Result<()> {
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
        if source.is_record() || doc.fields.contains_key("byte_range") {
            ensure!(
                self.read_source(id, doc, source, None)? == bytes,
                SourceMismatch(id)
            );
            if bytes.len() == self.source_reads[&id].total_bytes {
                self.matched_source_bytes.insert(id);
            }
        } else {
            // The evidence walk already checked the complete blob and its access.
            ensure!(Id::blob(&bytes) == source, SourceMismatch(id));
            self.matched_source_bytes.insert(id);
        }
        Ok(())
    }

    pub(super) fn same(&mut self, left: &Value, right: &Value) -> Result<bool> {
        ensure!(left.kind() == right.kind(), Incompatible);
        if matches!(left, Value::Term { .. }) {
            self.spend(left.size(self.grants.limits.depth)?)?;
        } else if let Value::Bytes { data, .. } | Value::Json { data, .. } = left {
            self.spend(data.len().div_ceil(256))?;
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
        let kinds = datatype.slots(name)?;
        ensure!(kinds.len() == args.len(), Incompatible);
        Ok((name, args, kinds.to_vec()))
    }

    pub(super) fn construct(&mut self, schema: Id, name: &str, args: Vec<Value>) -> Result<Value> {
        let value = Value::Term {
            schema,
            constructor: name.to_owned(),
            args: args.into(),
        };
        self.spend(value.size(self.grants.limits.depth)?)?;
        Ok(value)
    }

    /// An assumption or a proof goal is closed. It cannot pick up a value
    /// supplied by the proof or the evaluator.
    pub(super) fn literal(&mut self, schema: Id, term: &Json) -> Result<Value> {
        self.read_term(schema, term, &mut BTreeMap::new(), 0)
    }

    /// Decode closed reported data in reference units. Keep the more restrictive
    /// constructor-only grammar of proof goals and assumptions independent.
    pub(super) fn reported(&mut self, schema: Id, raw: &Json, depth: usize) -> Result<Value> {
        self.charge(depth)?;
        match &*self.types[&schema] {
            Type::Quantity { .. } => Ok(Value::Number {
                quantity: schema,
                value: super::Fraction::deserialize(raw).context(Invalid)?,
                unit: None,
            }),
            Type::Vocabulary(_) => self.symbol(schema, raw.as_str().context(Invalid)?),
            Type::Json | Type::Text { .. } => self.json_input(schema, raw),
            Type::Bytes | Type::Format { .. } => {
                let bytes = super::portable::decode_hex(
                    raw.as_str().context(Invalid)?,
                    super::MAX_VALUE_BYTES,
                )?;
                self.typed_bytes(schema, bytes.into(), depth)
            }
            Type::Datatype(_) => {
                let (tag, args, kinds) = self.constructor(schema, raw)?;
                let args = args
                    .iter()
                    .zip(kinds)
                    .map(|(arg, kind)| self.reported(kind, arg, depth + 1))
                    .collect::<Result<_>>()?;
                self.construct(schema, tag, args)
            }
            _ => bail!(Incompatible),
        }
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
        ensure!(depth <= self.grants.limits.depth, Depth);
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
