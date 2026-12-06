//! Read research fields before a map can discard an earlier value of the same key.
use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::{collections::BTreeMap, fmt, marker::PhantomData};

pub(super) fn fields<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<BTreeMap<String, Value>, D::Error> {
    input.deserialize_map(UniqueNames(JsonValue))
}

/// Decode named resources and case IDs before a map can overwrite an earlier entry.
pub(crate) fn named<'de, D: Deserializer<'de>, V: Deserialize<'de>>(
    input: D,
) -> Result<BTreeMap<String, V>, D::Error> {
    input.deserialize_map(UniqueNames(PhantomData::<V>))
}

#[cfg(feature = "cli")]
pub(crate) fn named_from_slice<V: de::DeserializeOwned>(
    bytes: &[u8],
) -> serde_json::Result<BTreeMap<String, V>> {
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let entries = named(&mut decoder)?;
    decoder.end()?;
    Ok(entries)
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

#[derive(Clone, Copy)]
struct JsonValue;

pub(crate) fn value<'de, D: Deserializer<'de>>(input: D) -> Result<Value, D::Error> {
    input.deserialize_any(JsonValue)
}

impl<'de> DeserializeSeed<'de> for JsonValue {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Value, D::Error> {
        value(input)
    }
}

impl<'de> Visitor<'de> for JsonValue {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value with unique object keys")
    }

    fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Value, M::Error> {
        Ok(Value::Object(
            UniqueNames(JsonValue).visit_map(map)?.into_iter().collect(),
        ))
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Value, S::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(JsonValue)? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("nonfinite number"))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
}
