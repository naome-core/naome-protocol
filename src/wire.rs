use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fmt, str::FromStr};

pub const MAX_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_DEPTH: usize = 48;
pub(crate) const MAX_TERMS: usize = 500_000;

/// Stage serialized output without ever retaining a prefix beyond the caller's limit.
pub(crate) struct LimitedBuffer {
    pub bytes: Vec<u8>,
    pub limit: usize,
    pub message: &'static str,
}

impl std::io::Write for LimitedBuffer {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.len() > self.limit - self.bytes.len() {
            return Err(std::io::Error::other(self.message));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct Id {
    suite: u8,
    class: u8,
    digest: [u8; 32],
}

#[derive(thiserror::Error, Debug)]
#[error("identity mismatch for {0}")]
pub(crate) struct IdentityMismatch(Id);

impl Id {
    fn new(suite: u8, class: u8, tag: &[u8], bytes: &[u8]) -> Self {
        let mut hash = Sha256::new();
        hash.update(tag);
        hash.update([0]);
        hash.update(bytes);
        Self {
            suite,
            class,
            digest: hash.finalize().into(),
        }
    }
    pub fn record(bytes: &[u8]) -> Self {
        Self::new(1, 0, b"REP-record", bytes)
    }
    pub fn blob(bytes: &[u8]) -> Self {
        Self::new(1, 1, b"REP-blob", bytes)
    }
    /// Compute the ordinary blob ID incrementally, without retaining the file.
    pub fn read_blob_id(mut reader: impl std::io::Read) -> Result<Self> {
        let mut hash = Sha256::new_with_prefix(b"REP-blob\0");
        std::io::copy(&mut reader, &mut hash)?;
        Ok(Self::from_blob_digest(hash.finalize().into()))
    }
    pub fn blob_digest(self) -> Option<[u8; 32]> {
        (self.class == 1).then_some(self.digest)
    }
    pub fn from_blob_digest(digest: [u8; 32]) -> Self {
        Self {
            suite: 1,
            class: 1,
            digest,
        }
    }
    pub fn is_record(self) -> bool {
        self.class == 0
    }
    pub fn verify(self, bytes: &[u8]) -> Result<()> {
        let actual = if self.is_record() {
            Self::record(bytes)
        } else {
            Self::blob(bytes)
        };
        ensure!(actual == self, IdentityMismatch(self));
        Ok(())
    }
    fn term(self) -> Term {
        Term::Array(vec![
            Term::Uint(self.suite.into()),
            Term::Uint(self.class.into()),
            Term::Bytes(self.digest.to_vec()),
        ])
    }
    fn read(t: &Term) -> Result<Self> {
        let [Term::Uint(s), Term::Uint(c), Term::Bytes(d)] = t.array()? else {
            bail!("invalid reference")
        };
        Self::checked_reference(*s, *c, d)
    }
    pub(crate) fn reference_parts(&self) -> (u8, u8, &[u8; 32]) {
        (self.suite, self.class, &self.digest)
    }
    pub(crate) fn checked_reference(suite: u64, class: u64, digest: &[u8]) -> Result<Self> {
        ensure!(
            matches!((suite, class), (1, 0) | (1, 1)),
            "unknown reference suite or class"
        );
        Ok(Self {
            suite: suite as u8,
            class: class as u8,
            digest: digest.try_into().context("invalid digest length")?,
        })
    }
}
impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut encoded = [0; 64];
        hex::encode_to_slice(self.digest, &mut encoded).map_err(|_| fmt::Error)?;
        let digest = std::str::from_utf8(&encoded).map_err(|_| fmt::Error)?;
        write!(f, "{}:{}:{digest}", self.suite, self.class)
    }
}
impl FromStr for Id {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let mut digest = [0; 32];
        ensure!(s.len() == 4 + 2 * digest.len(), "invalid identifier length");
        let mut parts = s.split(':');
        let suite_text = parts.next().context("missing suite")?;
        let suite = suite_text.parse()?;
        let class_text = parts.next().context("missing class")?;
        let class = class_text.parse()?;
        let encoded = parts.next().context("missing digest")?;
        hex::decode_to_slice(encoded, &mut digest)?;
        let id = Self::checked_reference(suite, class, &digest)?;
        ensure!(
            suite_text.len() == 1
                && class_text.len() == 1
                && parts.next().is_none()
                && !encoded.bytes().any(|byte| byte.is_ascii_uppercase()),
            "noncanonical identifier"
        );
        Ok(id)
    }
}
impl Serialize for Id {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Term {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Term>),
}
impl Term {
    fn array(&self) -> Result<&[Term]> {
        if let Self::Array(x) = self {
            Ok(x)
        } else {
            bail!("expected array")
        }
    }
    fn uint(&self) -> Result<u64> {
        if let Self::Uint(x) = self {
            Ok(*x)
        } else {
            bail!("expected uint")
        }
    }
    pub(crate) fn tagged(&self) -> Value {
        use serde_json::json;
        match self {
            Self::Uint(n) => json!(["u", n.to_string()]),
            Self::Text(t) => json!(["t", t]),
            Self::Bytes(b) => json!(["b", hex::encode(b)]),
            Self::Array(a) => Value::Array(
                std::iter::once(Value::from("a"))
                    .chain(a.iter().map(Self::tagged))
                    .collect(),
            ),
        }
    }
    fn cbor(&self, out: &mut Vec<u8>) {
        match self {
            Self::Uint(n) => header(0, *n, out),
            Self::Bytes(b) => {
                header(2, b.len() as u64, out);
                out.extend(b)
            }
            Self::Text(t) => {
                header(3, t.len() as u64, out);
                out.extend(t.as_bytes())
            }
            Self::Array(a) => {
                header(4, a.len() as u64, out);
                for t in a {
                    t.cbor(out)
                }
            }
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.cbor(&mut out);
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_BYTES, "byte budget exhausted");
        let mut left = MAX_TERMS;
        let mut input = bytes;
        let term = read_cbor(&mut input, 0, &mut left)?;
        ensure!(input.is_empty(), "trailing bytes");
        ensure!(term.encode() == bytes, "noncanonical encoding");
        Ok(term)
    }
}
fn charge(depth: usize, left: &mut usize) -> Result<()> {
    ensure!(depth <= MAX_DEPTH && *left > 0, "decoder budget exhausted");
    *left -= 1;
    Ok(())
}
fn header(major: u8, n: u64, out: &mut Vec<u8>) {
    let tag = major << 5;
    match n {
        0..=23 => out.push(tag | n as u8),
        24..=255 => out.extend([tag | 24, n as u8]),
        256..=65535 => {
            out.push(tag | 25);
            out.extend((n as u16).to_be_bytes())
        }
        65536..=4294967295 => {
            out.push(tag | 26);
            out.extend((n as u32).to_be_bytes())
        }
        _ => {
            out.push(tag | 27);
            out.extend(n.to_be_bytes())
        }
    }
}
fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (a, b) = input.split_at_checked(n).context("truncated CBOR")?;
    *input = b;
    Ok(a)
}
fn read_cbor(input: &mut &[u8], depth: usize, left: &mut usize) -> Result<Term> {
    charge(depth, left)?;
    let tag = take(input, 1)?[0];
    let n = match tag & 31 {
        v @ 0..=23 => u64::from(v),
        v @ 24..=27 => {
            let mut buf = [0; 8];
            let count = 1usize << (v - 24);
            buf[8 - count..].copy_from_slice(take(input, count)?);
            u64::from_be_bytes(buf)
        }
        _ => bail!("invalid length"),
    };
    if tag >> 5 == 0 {
        return Ok(Term::Uint(n));
    }
    let len = usize::try_from(n)?;
    match tag >> 5 {
        2 => Ok(Term::Bytes(take(input, len)?.to_vec())),
        3 => Ok(Term::Text(std::str::from_utf8(take(input, len)?)?.into())),
        4 => {
            ensure!(len <= input.len(), "truncated array");
            ensure!(len <= *left, "decoder budget exhausted");
            Ok(Term::Array(
                (0..len)
                    .map(|_| read_cbor(input, depth + 1, left))
                    .collect::<Result<_>>()?,
            ))
        }
        _ => bail!("unknown CBOR type"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    pub role: u64,
    pub target: Id,
    pub qualifier: Term,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub kind: u64,
    pub profile: Id,
    pub body: Term,
    pub edges: Vec<Edge>,
    pub access: Id,
    pub critical: Vec<u64>,
}
impl Record {
    pub fn encode(&self) -> Vec<u8> {
        Term::Array(vec![
            Term::Uint(self.kind),
            self.profile.term(),
            self.body.clone(),
            Term::Array(
                self.edges
                    .iter()
                    .map(|e| {
                        Term::Array(vec![
                            Term::Uint(e.role),
                            e.target.term(),
                            e.qualifier.clone(),
                        ])
                    })
                    .collect(),
            ),
            self.access.term(),
            Term::Array(self.critical.iter().map(|x| Term::Uint(*x)).collect()),
        ])
        .encode()
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let t = Term::decode(bytes)?;
        let [kind, p, body, edges, a, x] = t.array()? else {
            bail!("invalid envelope")
        };
        let critical = x
            .array()?
            .iter()
            .map(Term::uint)
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            critical.windows(2).all(|w| w[0] < w[1]),
            "unordered critical extensions"
        );
        let edges = edges
            .array()?
            .iter()
            .map(|t| {
                let [k, r, q] = t.array()? else {
                    bail!("invalid edge")
                };
                Ok(Edge {
                    role: k.uint()?,
                    target: Id::read(r)?,
                    qualifier: q.clone(),
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            kind: kind.uint()?,
            profile: Id::read(p)?,
            body: body.clone(),
            edges,
            access: Id::read(a)?,
            critical,
        })
    }
    pub fn inputs(&self) -> impl Iterator<Item = Id> + '_ {
        std::iter::once(self.profile)
            .chain(std::iter::once(self.access))
            .chain(self.edges.iter().map(|e| e.target))
    }
}
