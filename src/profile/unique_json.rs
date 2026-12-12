//! Read research fields before a map can discard an earlier value of the same key.
use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Serialize, Serializer};
use serde_json::{Number, Value, value::RawValue};
use std::{collections::BTreeMap, fmt, marker::PhantomData};

pub(super) fn fields<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<BTreeMap<String, Value>, D::Error> {
    let raw = Box::<RawValue>::deserialize(input)?;
    parse_fields(&raw).map_err(de::Error::custom)
}

pub(super) fn parse_fields(raw: &RawValue) -> serde_json::Result<BTreeMap<String, Value>> {
    serde_json::Deserializer::from_str(raw.get()).deserialize_map(UniqueNames(JsonValue(0)))
}

/// Decode named resources and case IDs before a map can overwrite an earlier entry.
pub(crate) fn named<'de, D: Deserializer<'de>, V: Deserialize<'de>>(
    input: D,
) -> Result<BTreeMap<String, V>, D::Error> {
    input.deserialize_map(UniqueNames(PhantomData::<V>))
}

struct UniqueNames<S>(S);

impl<'de, S: Copy + DeserializeSeed<'de>> Visitor<'de> for UniqueNames<S> {
    type Value = BTreeMap<String, S::Value>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object with unique keys")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut fields = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            match fields.entry(key) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(map.next_value_seed(self.0)?);
                }
                std::collections::btree_map::Entry::Occupied(entry) => {
                    return Err(de::Error::custom(format!(
                        "duplicate key {:?}",
                        entry.key()
                    )));
                }
            }
        }
        Ok(fields)
    }
}

// A downstream crate can enable arbitrary_precision, where deserialize_any
// presents some numbers as synthetic maps. Read the actual token so that
// user-defined keys (including serializer-reserved names) remain ordinary keys.
#[derive(Clone, Copy)]
struct JsonValue(u8);

pub(crate) fn value<'de, D: Deserializer<'de>>(input: D) -> Result<Value, D::Error> {
    let raw = Box::<RawValue>::deserialize(input)?;
    JsonValue(0).parse(raw.get()).map_err(de::Error::custom)
}

impl<'de> DeserializeSeed<'de> for JsonValue {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Value, D::Error> {
        // Nested values borrow from one contiguous input, even for a stream reader.
        let raw = <&RawValue>::deserialize(input)?;
        self.parse(raw.get()).map_err(de::Error::custom)
    }
}

impl JsonValue {
    fn parse(self, raw: &str) -> serde_json::Result<Value> {
        // Each nested raw fragment starts a fresh decoder. Preserve the JSON
        // nesting bound for the enclosing research array and fields object.
        let mut input = serde_json::Deserializer::from_str(raw);
        match raw.as_bytes()[0] {
            b'{' | b'[' if self.0 >= 125 => Err(de::Error::custom("recursion limit exceeded")),
            b'{' => input
                .deserialize_map(UniqueNames(Self(self.0 + 1)))
                .map(|fields| Value::Object(fields.into_iter().collect())),
            b'[' => input.deserialize_seq(Self(self.0 + 1)),
            _ => {
                let mut value = serde_json::from_str(raw)?;
                normalize(&mut value)?;
                Ok(value)
            }
        }
    }
}

impl<'de> Visitor<'de> for JsonValue {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of JSON values")
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Value, S::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(self)? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }
}

/// Apply the research number grammar to both parsed and caller-built fields.
/// Negative zero is a float even if an arbitrary-precision parser accepts it as i64.
pub(super) fn normalize(value: &mut Value) -> serde_json::Result<()> {
    match value {
        Value::Number(n) if !n.is_u64() && n.as_i64().is_none_or(|i| i >= 0) => {
            *n = n
                .as_f64()
                .and_then(Number::from_f64)
                .ok_or_else(|| <serde_json::Error as de::Error>::custom("number out of range"))?;
        }
        Value::Array(values) => values.iter_mut().try_for_each(normalize)?,
        Value::Object(fields) => {
            fields.sort_keys();
            fields.values_mut().try_for_each(normalize)?;
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn canonical_bytes(mut value: Value) -> serde_json::Result<Vec<u8>> {
    normalize(&mut value)?;
    serde_json::to_vec(&value)
}

/// Keep dynamic subtrees canonical without reordering the surrounding typed fields.
pub(crate) fn sorted_fields<T: Serialize, S: Serializer>(
    value: &T,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut fields = serde_json::to_value(value).map_err(serde::ser::Error::custom)?;
    normalize(&mut fields).map_err(serde::ser::Error::custom)?;
    fields.serialize(serializer)
}
