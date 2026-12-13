//! Read research fields before a map can discard an earlier value of the same key.
use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Serialize, Serializer};
use serde_json::{Number, Value};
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

struct UniqueNames<S>(S);

impl<'de, S: Copy + DeserializeSeed<'de>> Visitor<'de> for UniqueNames<S> {
    type Value = BTreeMap<String, S::Value>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object with unique keys")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let first = map.next_key::<String>()?;
        self.read(map, first)
    }
}

impl<S> UniqueNames<S> {
    fn read<'de, M: MapAccess<'de>>(
        self,
        mut map: M,
        mut next: Option<String>,
    ) -> Result<BTreeMap<String, S::Value>, M::Error>
    where
        S: Copy + DeserializeSeed<'de>,
    {
        let mut fields = BTreeMap::new();
        while let Some(key) = next {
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
            next = map.next_key()?;
        }
        Ok(fields)
    }
}

// With arbitrary_precision, serde_json presents some numbers as a synthetic
// one-entry map. Real JSON keys honor a newtype wrapper, including literal
// keys with the same spelling. Only the synthetic marker bypasses the wrapper.
enum FirstKey {
    Name(String),
    Number,
}

impl<'de> Deserialize<'de> for FirstKey {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct Key;
        impl<'de> Visitor<'de> for Key {
            type Value = FirstKey;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object key")
            }

            fn visit_newtype_struct<D: Deserializer<'de>>(
                self,
                key: D,
            ) -> Result<FirstKey, D::Error> {
                String::deserialize(key).map(FirstKey::Name)
            }

            fn visit_borrowed_str<E: de::Error>(self, key: &'de str) -> Result<FirstKey, E> {
                match key {
                    "$serde_json::private::Number" => Ok(FirstKey::Number),
                    _ => Ok(FirstKey::Name(key.into())),
                }
            }
        }
        input.deserialize_newtype_struct("JsonObjectKey", Key)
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

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Value, M::Error> {
        let first = match map.next_key::<FirstKey>()? {
            Some(FirstKey::Number) => {
                let number = map
                    .next_value::<String>()?
                    .parse()
                    .map_err(de::Error::custom)?;
                return self.visit_f64(number);
            }
            Some(FirstKey::Name(name)) => Some(name),
            None => None,
        };
        Ok(Value::Object(
            UniqueNames(self).read(map, first)?.into_iter().collect(),
        ))
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Value, S::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(self)? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        // JSON zero is unsigned. A signed zero can arrive through an existing
        // arbitrary-precision Value when the original token was -0.
        if value == 0 {
            return self.visit_f64(-0.0);
        }
        Ok(value.into())
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i128<E: de::Error>(self, value: i128) -> Result<Value, E> {
        self.visit_f64(value as f64)
    }

    fn visit_u128<E: de::Error>(self, value: u128) -> Result<Value, E> {
        self.visit_f64(value as f64)
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("number out of range"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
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
