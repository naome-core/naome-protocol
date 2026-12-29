//! The same query is accepted by the library and the JSON command. No SQL or
//! tokenizer expression supplied by the caller is ever executed.
use super::SearchError;
use crate::{
    profile::{
        Document, Kind,
        unique_json::{self, json_object},
    },
    wire::Id,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};
use std::collections::BTreeSet;

pub const MAX_QUERY_BYTES: usize = 64 * 1024;
pub const MAX_CLAUSES: usize = 64;
pub const MAX_DEPTH: usize = 12;
pub const MAX_TERMS: usize = 64;
pub const MAX_HITS: usize = 256;
pub const MAX_STEPS: usize = 100_000;
pub const MAX_READ_BYTES: usize = 128 << 20;
pub const LABEL_BYTES: usize = 256;

pub const fn default_budget() -> usize {
    10_000
}
pub const fn default_byte_limit() -> usize {
    64 << 20
}
pub const fn default_limit() -> usize {
    50
}

json_object! {
    /// Structural discovery over readable research records at one snapshot.
    #[derive(Debug, Clone, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct SearchQuery {
        pub filter: Filter,
        /// Omit records already readable at this independently selected snapshot.
        #[serde(default, skip_serializing_if="Option::is_none")]
        pub since: Option<Id>,
        #[serde(default="default_budget")]
        pub budget: usize,
        #[serde(default="default_byte_limit")]
        pub byte_limit: usize,
        #[serde(default="default_limit")]
        pub limit: usize,
    }
}

/// Each nested link takes exactly one step. All sibling links start from
/// the same record. An empty conjunction names the readable inventory.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Filter {
    All(Vec<Filter>),
    Any(Vec<Filter>),
    Not(Box<Filter>),
    Id(Id),
    Kind(Kind),
    Subject(String),
    Scope(String),
    Text(TextTest),
    Field(FieldFilter),
    Link(LinkFilter),
}

json_object! {
    #[derive(Debug, Clone, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct LinkFilter {
        pub direction: Direction,
        #[serde(default, skip_serializing_if="Option::is_none")]
        pub role: Option<String>,
        #[serde(default, skip_serializing_if="Option::is_none")]
        pub qualifier: Option<String>,
        #[serde(default, skip_serializing_if="Option::is_none")]
        pub filter: Option<Box<Filter>>,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Out,
    In,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TextTest {
    All(String),
    Term(String),
    Phrase(String),
    Prefix(String),
}

json_object! {
    #[derive(Debug, Clone, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct FieldFilter {
        pub path: Vec<FieldPart>,
        pub test: FieldTest,
    }
}

/// String keys are literal, including dots, slashes, empty strings and digits.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FieldPart {
    Key(String),
    Index(usize),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FieldTest {
    Eq(#[serde(deserialize_with = "crate::profile::unique_json::value")] Value),
    Is(JsonType),
    Range(NumberRange),
    Text(TextTest),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsonType {
    Null,
    Boolean,
    Number,
    String,
    Array,
    Object,
}

json_object! {
    #[derive(Debug, Clone, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct NumberRange {
        #[serde(default, skip_serializing_if="Option::is_none")]
        pub min: Option<Decimal>,
        #[serde(default, skip_serializing_if="Option::is_none")]
        pub max: Option<Decimal>,
        #[serde(default)]
        pub min_exclusive: bool,
        #[serde(default)]
        pub max_exclusive: bool,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Decimal(pub Number);

impl<'de> Deserialize<'de> for Decimal {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        match unique_json::value(input)? {
            Value::Number(n) => Ok(Self(n)),
            _ => Err(serde::de::Error::custom("expected a JSON number")),
        }
    }
}

/// An order-preserving key, exact even outside binary64. For equal orders
/// the first differing significant digit decides. Reverse both the digits
/// and the end marker for negatives. Never expand powers of ten.
pub(super) fn numeric_key(n: &Number) -> Result<String> {
    let (digits, power) = unique_json::decimal_parts(n)?;
    if digits.is_empty() {
        return Ok("1".into());
    }
    let order = ((power + digits.len() as i64) as u64) ^ (1 << 63);
    if n.as_str().starts_with('-') {
        let mut key = format!("0{:016x}", !order);
        key.extend(
            digits
                .bytes()
                .map(|digit| char::from(b'9' - (digit - b'0'))),
        );
        key.push(':');
        Ok(key)
    } else {
        Ok(format!("2{order:016x}{digits}!"))
    }
}

impl NumberRange {
    pub(super) fn bounds(&self) -> Result<(Option<String>, Option<String>)> {
        let key = |n: &Decimal| numeric_key(&n.0);
        Ok((
            self.min.as_ref().map(key).transpose()?,
            self.max.as_ref().map(key).transpose()?,
        ))
    }

    fn validate(&self) -> Result<()> {
        let (min, max) = self.bounds()?;
        ensure!(
            (min.is_some() || max.is_some())
                && (!self.min_exclusive || min.is_some())
                && (!self.max_exclusive || max.is_some())
                && min.zip(max).is_none_or(
                    |(a, b)| a < b || a == b && !self.min_exclusive && !self.max_exclusive
                ),
            SearchError::InvalidSearch
        );
        Ok(())
    }

    fn contains(&self, n: &Number) -> Result<bool> {
        let key = numeric_key(n)?;
        let (lo, hi) = self.bounds()?;
        Ok(
            lo.is_none_or(|v| key > v || !self.min_exclusive && key == v)
                && hi.is_none_or(|v| key < v || !self.max_exclusive && key == v),
        )
    }
}

pub(super) fn tokens(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().flat_map(char::to_lowercase).collect())
}

pub(super) fn strings(value: &Value, visit: &mut impl FnMut(&str)) {
    match value {
        Value::String(s) => visit(s),
        Value::Array(values) => values.iter().for_each(|v| strings(v, visit)),
        Value::Object(values) => values.values().for_each(|v| strings(v, visit)),
        _ => {}
    }
}

impl TextTest {
    pub(super) fn words(&self) -> Vec<String> {
        let raw = match self {
            Self::All(s) | Self::Phrase(s) | Self::Term(s) | Self::Prefix(s) => s,
        };
        tokens(raw).take(MAX_TERMS + 1).collect()
    }

    fn validate(&self) -> Result<()> {
        let len = self.words().len();
        ensure!(
            (1..=MAX_TERMS).contains(&len)
                && (len == 1 || matches!(self, Self::All(_) | Self::Phrase(_))),
            SearchError::InvalidSearch
        );
        Ok(())
    }

    fn matches(&self, visit: impl FnOnce(&mut dyn FnMut(&str))) -> bool {
        let words = self.words();
        let mut remaining = words.iter().map(String::as_str).collect::<BTreeSet<_>>();
        let mut matched = false;
        visit(&mut |text| {
            if matched {
                return;
            }
            matched = match self {
                Self::Term(_) => tokens(text).any(|s| s == words[0]),
                Self::Prefix(_) => tokens(text).any(|s| s.starts_with(&words[0])),
                Self::All(_) => tokens(text).any(|s| {
                    remaining.remove(s.as_str());
                    remaining.is_empty()
                }),
                Self::Phrase(_) => {
                    let mut window = std::collections::VecDeque::with_capacity(words.len());
                    tokens(text).any(|word| {
                        if window.len() == words.len() {
                            window.pop_front();
                        }
                        window.push_back(word);
                        window == words
                    })
                }
            };
        });
        matched
    }

    pub(super) fn document(&self, doc: &Document) -> bool {
        self.matches(|visit| {
            visit(&doc.subject);
            visit(&doc.scope);
            for v in doc.fields.values() {
                strings(v, &mut |s| visit(s));
            }
        })
    }
}

impl FieldFilter {
    fn select<'a>(&self, doc: &'a Document) -> Option<&'a Value> {
        let (FieldPart::Key(first), tail) = self.path.split_first()? else {
            return None;
        };
        let mut v = doc.fields.get(first)?;
        for part in tail {
            v = match part {
                FieldPart::Key(key) => v.as_object()?.get(key)?,
                FieldPart::Index(i) => v.as_array()?.get(*i)?,
            };
        }
        Some(v)
    }

    pub(super) fn matches(&self, doc: &Document) -> Result<bool> {
        let Some(value) = self.select(doc) else {
            return Ok(false);
        };
        Ok(match &self.test {
            FieldTest::Eq(wanted) => value == wanted,
            FieldTest::Is(t) => {
                *t == match value {
                    Value::Null => JsonType::Null,
                    Value::Bool(_) => JsonType::Boolean,
                    Value::Number(_) => JsonType::Number,
                    Value::String(_) => JsonType::String,
                    Value::Array(_) => JsonType::Array,
                    Value::Object(_) => JsonType::Object,
                }
            }
            FieldTest::Range(range) => match value {
                Value::Number(n) => range.contains(n)?,
                _ => false,
            },
            FieldTest::Text(test) => value
                .as_str()
                .is_some_and(|s| test.matches(|visit| visit(s))),
        })
    }
}

impl Filter {
    // Rust callers may construct an arbitrary-precision Value directly.
    // Compare the same canonical decimals as the JSON adapter and cursor.
    pub(super) fn normalize(&mut self) -> Result<()> {
        match self {
            Self::All(nodes) | Self::Any(nodes) => {
                nodes.iter_mut().try_for_each(Self::normalize)?
            }
            Self::Not(child)
            | Self::Link(LinkFilter {
                filter: Some(child),
                ..
            }) => child.normalize()?,
            Self::Field(FieldFilter {
                test: FieldTest::Eq(value),
                ..
            }) => unique_json::normalize(value)?,
            _ => {}
        }
        Ok(())
    }

    fn validate(&self, depth: usize, total: &mut usize) -> Result<()> {
        *total += 1;
        ensure!(
            depth <= MAX_DEPTH && *total <= MAX_CLAUSES,
            SearchError::SearchLimit
        );
        match self {
            Self::Any(nodes) | Self::All(nodes) => {
                ensure!(
                    !nodes.is_empty() || matches!(self, Self::All(_)),
                    SearchError::InvalidSearch
                );
                for node in nodes {
                    node.validate(depth + 1, total)?;
                }
            }
            Self::Not(node) => node.validate(depth + 1, total)?,
            Self::Link(link) => {
                ensure!(link.role.as_deref() != Some(""), SearchError::InvalidSearch);
                if let Some(node) = &link.filter {
                    node.validate(depth + 1, total)?;
                }
            }
            Self::Field(field) => {
                ensure!(
                    matches!(field.path.first(), Some(FieldPart::Key(_)))
                        && field.path.len() <= crate::profile::MAX_JSON_DEPTH,
                    SearchError::InvalidSearch
                );
                match &field.test {
                    FieldTest::Text(t) => t.validate()?,
                    FieldTest::Range(r) => r.validate()?,
                    FieldTest::Eq(value) => ensure!(
                        unique_json::fits_depth(value, crate::profile::MAX_JSON_DEPTH - 2),
                        SearchError::SearchLimit
                    ),
                    FieldTest::Is(_) => {}
                }
            }
            Self::Text(t) => t.validate()?,
            _ => {}
        }
        Ok(())
    }
}

impl SearchQuery {
    pub fn new(filter: Filter) -> Self {
        Self {
            filter,
            since: None,
            budget: default_budget(),
            byte_limit: default_byte_limit(),
            limit: default_limit(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.since.is_none_or(|id| !id.is_record()),
            SearchError::InvalidSearch
        );
        ensure!(
            (1..=MAX_HITS).contains(&self.limit)
                && (1..=MAX_STEPS).contains(&self.budget)
                && (1..=MAX_READ_BYTES).contains(&self.byte_limit),
            SearchError::SearchLimit
        );
        self.filter.validate(1, &mut 0)?;
        ensure!(
            serde_json::to_vec(self)?.len() <= MAX_QUERY_BYTES,
            SearchError::SearchLimit
        );
        Ok(())
    }

    /// The page size and per-call work allowances can change between pages.
    pub fn identity(&self) -> Result<Id> {
        self.validate()?;
        let data = serde_json::to_value(("structural-search", &self.filter, self.since))?;
        Ok(Id::blob(&unique_json::canonical_bytes(data)?))
    }
}
