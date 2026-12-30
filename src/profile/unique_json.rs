//! Read research fields before a map can discard an earlier value of the same key.
use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Serialize, Serializer};
use serde_json::{Number, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    marker::PhantomData,
};

/// Use on sets nested in document fields. Reject repeats before losing multiplicity.
#[derive(serde::Deserialize)]
#[serde(try_from = "Vec<T>")]
pub(crate) struct UniqueSet<T: Ord>(pub BTreeSet<T>);

impl<T: Ord> TryFrom<Vec<T>> for UniqueSet<T> {
    type Error = &'static str;

    fn try_from(values: Vec<T>) -> Result<Self, Self::Error> {
        let n = values.len();
        let set = BTreeSet::from_iter(values);
        (set.len() == n)
            .then_some(Self(set))
            .ok_or("duplicate set member")
    }
}

pub(crate) fn set<'de, D: Deserializer<'de>, T: Ord + Deserialize<'de>>(
    input: D,
) -> Result<BTreeSet<T>, D::Error> {
    UniqueSet::deserialize(input).map(|items| items.0)
}

pub(crate) fn sets<'de, D, K, T>(input: D) -> Result<BTreeMap<K, BTreeSet<T>>, D::Error>
where
    D: Deserializer<'de>,
    K: Ord + fmt::Debug + Deserialize<'de>,
    T: Ord + Deserialize<'de>,
{
    let groups: BTreeMap<K, UniqueSet<T>> = named(input)?;
    Ok(groups.into_iter().map(|(k, v)| (k, v.0)).collect())
}

pub(super) fn fields<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<BTreeMap<String, Value>, D::Error> {
    input.deserialize_map(UniqueNames(JsonValue(false), PhantomData))
}

/// Decode names and record IDs before a map can overwrite an earlier entry.
pub(crate) fn named<
    'de,
    D: Deserializer<'de>,
    K: Ord + fmt::Debug + Deserialize<'de>,
    V: Deserialize<'de>,
>(
    input: D,
) -> Result<BTreeMap<K, V>, D::Error> {
    input.deserialize_map(UniqueNames(PhantomData::<V>, PhantomData))
}

struct UniqueNames<S, K>(S, PhantomData<K>);

impl<'de, S, K> Visitor<'de> for UniqueNames<S, K>
where
    S: Copy + DeserializeSeed<'de>,
    K: Ord + fmt::Debug + Deserialize<'de>,
{
    type Value = BTreeMap<K, S::Value>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object with unique keys")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let first = map.next_key::<K>()?;
        self.read(map, first)
    }
}

impl<S, K> UniqueNames<S, K> {
    fn read<'de, M: MapAccess<'de>>(
        self,
        mut map: M,
        mut next: Option<K>,
    ) -> Result<BTreeMap<K, S::Value>, M::Error>
    where
        S: Copy + DeserializeSeed<'de>,
        K: Ord + fmt::Debug + Deserialize<'de>,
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

#[derive(Clone, Copy)]
struct Key(bool);

impl<'de> DeserializeSeed<'de> for Key {
    type Value = FirstKey;
    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Self::Value, D::Error> {
        input.deserialize_newtype_struct("JsonObjectKey", self)
    }
}

impl<'de> Visitor<'de> for Key {
    type Value = FirstKey;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object key")
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, key: D) -> Result<FirstKey, D::Error> {
        if self.0 {
            key.deserialize_bytes(Key(false))
        } else {
            String::deserialize(key).map(FirstKey::Name)
        }
    }

    fn visit_bytes<E: de::Error>(self, key: &[u8]) -> Result<FirstKey, E> {
        self.visit_str(std::str::from_utf8(key).map_err(E::custom)?)
    }

    fn visit_borrowed_str<E: de::Error>(self, key: &'de str) -> Result<FirstKey, E> {
        match key {
            "$serde_json::private::Number" => Ok(FirstKey::Number),
            _ => self.visit_str(key),
        }
    }
    fn visit_str<E: de::Error>(self, key: &str) -> Result<FirstKey, E> {
        Ok(FirstKey::Name(key.into()))
    }
}

#[derive(Clone, Copy)]
struct JsonValue(bool);

pub(crate) fn value<'de, D: Deserializer<'de>>(input: D) -> Result<Value, D::Error> {
    input.deserialize_any(JsonValue(false))
}

/// Decode one complete JSON value, including exact numbers and literal field names.
pub(crate) fn from_slice(data: &[u8]) -> serde_json::Result<Value> {
    let mut reader = serde_json::Deserializer::from_slice(data);
    let parsed = value(&mut reader)?;
    reader.end()?;
    Ok(parsed)
}

/// A tagged enum buffers its fields before visiting them. With a reader,
/// only the number marker is borrowed. All actual keys are owned.
pub(crate) fn buffered<'de, D: Deserializer<'de>>(input: D) -> Result<Value, D::Error> {
    input.deserialize_any(JsonValue(true))
}

impl<'de> DeserializeSeed<'de> for JsonValue {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Value, D::Error> {
        input.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for JsonValue {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value with unique object keys")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Value, M::Error> {
        let first = match map.next_key_seed(Key(self.0))? {
            Some(FirstKey::Number) => {
                let mut number: Number = map
                    .next_value::<String>()?
                    .parse()
                    .map_err(de::Error::custom)?;
                canonical_number(&mut number).map_err(de::Error::custom)?;
                return Ok(Value::Number(number));
            }
            Some(FirstKey::Name(name)) => Some(name),
            None => None,
        };
        Ok(Value::Object(
            UniqueNames(self, PhantomData)
                .read(map, first)?
                .into_iter()
                .collect(),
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
        Ok(value.into())
    }

    fn visit_u128<E: de::Error>(self, value: u128) -> Result<Value, E> {
        Ok(value.into())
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

/// Return the unsigned significant digits and their power of ten. Never
/// expand an exponent into a run of zeros sized by the submitted number.
pub(crate) fn decimal_parts(n: &Number) -> serde_json::Result<(String, i64)> {
    let magnitude = n.as_str().trim_start_matches('-');
    let (mantissa, exponent) = magnitude.split_once(['e', 'E']).unwrap_or((magnitude, "0"));
    let exponent = exponent.parse::<i32>().map_err(de::Error::custom)?;
    let (whole, tail) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = [whole, tail].concat();
    let significant = digits.trim_start_matches('0');
    let trimmed = significant.trim_end_matches('0');
    let power =
        i64::from(exponent) - tail.len() as i64 + (significant.len() - trimmed.len()) as i64;
    Ok((trimmed.to_owned(), power))
}

/// Preserve integer tokens and distinguish decimals from integers. Use the
/// established display boundaries without converting the coefficient to binary64.
fn canonical_number(n: &mut Number) -> serde_json::Result<()> {
    let raw = n.as_str();
    if raw != "-0" && !raw.contains(['.', 'e', 'E']) {
        return Ok(());
    }
    let (digits, power) = decimal_parts(n)?;
    let mut text = if raw.starts_with('-') {
        String::from("-")
    } else {
        String::new()
    };
    if digits.is_empty() {
        text.push_str("0.0");
    } else {
        let exponent = i32::try_from(power + digits.len() as i64 - 1).map_err(de::Error::custom)?;
        if !(-5..=15).contains(&exponent) {
            text.push_str(&digits[..1]);
            if digits.len() > 1 {
                text.push('.');
                text.push_str(&digits[1..]);
            }
            text.push_str(&format!("e{exponent:+}"));
        } else if exponent < 0 {
            text.push_str("0.");
            text.extend(std::iter::repeat_n('0', (-exponent - 1) as usize));
            text.push_str(&digits);
        } else {
            let at = exponent as usize + 1;
            if at >= digits.len() {
                text.push_str(&digits);
                text.extend(std::iter::repeat_n('0', at - digits.len()));
                text.push_str(".0");
            } else {
                text.push_str(&digits[..at]);
                text.push('.');
                text.push_str(&digits[at..]);
            }
        }
    }
    if raw != text {
        *n = text.parse()?;
    }
    Ok(())
}

/// Count containers, including empty ones. Text and scalar values consume no level.
pub(crate) fn fits_depth(value: &Value, levels: usize) -> bool {
    match value {
        Value::Array(values) => levels > 0 && values.iter().all(|v| fits_depth(v, levels - 1)),
        Value::Object(fields) => levels > 0 && fields.values().all(|v| fits_depth(v, levels - 1)),
        _ => true,
    }
}

pub(crate) fn normalize(value: &mut Value) -> serde_json::Result<()> {
    match value {
        Value::Number(n) => canonical_number(n)?,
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

// A real key may be borrowed when decoding a slice or a borrowed Value.
// Once buffered from an owned reader, only numeric markers can be borrowed.
pub(crate) struct EnumFields;

impl<'de> Visitor<'de> for EnumFields {
    type Value = BTreeMap<String, Value>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a typed JSON object")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        use std::borrow::Cow;
        #[derive(serde::Deserialize)]
        struct Name<'a>(#[serde(borrow)] Cow<'a, str>);
        let first = map.next_key::<Name>()?.map(|Name(name)| name);
        let buffered = !matches!(first, Some(Cow::Borrowed(_)));
        UniqueNames(JsonValue(buffered), PhantomData).read(map, first.map(Cow::into_owned))
    }
}

// Each wire object serializes by field name and rejects unknown fields and
// positional sequences. Forward the map directly so field decoders can
// detect duplicate keys and preserve exact numbers.
macro_rules! json_object {
    ($(#[doc = $doc:expr])* $(#[derive($($derive:path),*)])? $(#[serde($defaults:ident)])?
        $vis:vis struct $name:ident $(<$($param:ident),+>)? { $($fields:tt)* }) => {
        $(#[doc = $doc])*
        #[derive(serde::Serialize $($(, $derive)*)?)]
        #[serde(deny_unknown_fields $(, $defaults)?)]
        $vis struct $name $(<$($param),+>)? { $($fields)* }

        impl<'de $($(, $param: serde::Deserialize<'de>)+)?> serde::Deserialize<'de> for $name $(<$($param),+>)? {
            fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
                struct Object<T>(std::marker::PhantomData<T>);
                impl<'de $($(, $param: serde::Deserialize<'de>)+)?> serde::de::Visitor<'de> for Object<$name $(<$($param),+>)?> {
                    type Value = $name $(<$($param),+>)?;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str(concat!("a ", stringify!($name), " object"))
                    }
                    fn visit_map<Fields: serde::de::MapAccess<'de>>(self, map: Fields) -> Result<Self::Value, Fields::Error> {
                        type Target $(<$($param),+>)? = $name $(<$($param),+>)?;
                        #[derive(serde::Deserialize)]
                        // Defaults belong to the target, not to the remote decoder.
                        #[serde(remote = "Target", deny_unknown_fields $(, $defaults, bound(deserialize = ""))?)]
                        struct Decoder $(<$($param),+>)? { $($fields)* }
                        Decoder::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    }
                }
                input.deserialize_map(Object(std::marker::PhantomData::<Self>))
            }
        }
    };
}
pub(crate) use json_object;

// Serde buffers tagged and untagged enums before it visits their fields.
// Own the real JSON keys before buffering, including from borrowed inputs.
// Keep the generated decoder private and derive both directions together.
macro_rules! exact_enum {
    ($(#[doc = $doc:expr])* #[derive($($derive:path),*)] #[serde($($options:tt)*)]
        pub enum $name:ident { $($variants:tt)* }) => {
        $(#[doc = $doc])*
        #[derive($($derive),*, serde::Serialize)]
        #[serde($($options)*)]
        pub enum $name { $($variants)* }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
                use serde::de::Error;
                type Target = $name;
                #[derive($($derive),*, serde::Deserialize)]
                #[serde(remote = "Target", $($options)*)]
                enum Decoder { $($variants)* }
                let object = input.deserialize_map($crate::profile::unique_json::EnumFields)?;
                let bytes = serde_json::to_vec(&object).map_err(D::Error::custom)?;
                Decoder::deserialize(&mut serde_json::Deserializer::from_reader(bytes.as_slice()))
                    .map_err(D::Error::custom)
            }
        }
    };
}
pub(crate) use exact_enum;
