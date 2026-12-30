//! One page-local dictionary for every tree. Keep ID components binary
//! even inside compound keys. Page identity is still over canonical JSON.
use super::{FANOUT, Id, MAX_PAGE, Page};
use crate::prelude::*;
use std::fmt::Write as _;

const LEAF: u8 = 6;
const BRANCH: u8 = 7;
const VALUE: u8 = 128;
const FIRST_REF: u8 = 5;
const SLOTS: usize = (VALUE - FIRST_REF) as usize;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Part<S> {
    Pin(Id),
    Text(S),
}
use Part::*;

pub(super) fn encode(page: &Page) -> Result<Vec<u8>> {
    let (tag, rows) = match page {
        Page::Leaf(rows) => (LEAF, rows),
        Page::Branch(rows) => (BRANCH, rows),
    };
    let mut out = Vec::with_capacity(1 + rows.len() * 40);
    out.push(tag);
    let mut dictionary = BTreeMap::new();
    for (key, value) in rows {
        let parts = key
            .split('/')
            .map(|s| (0, Id::from_text(s.as_bytes()).map_or(Text(s), Pin)));
        for (flag, part) in parts.chain([(VALUE, Pin(*value))]) {
            if let Some(&slot) = dictionary.get(&part) {
                out.push(flag | slot);
                continue;
            }
            if dictionary.len() < SLOTS {
                dictionary.insert(part, dictionary.len() as u8 + FIRST_REF);
            }
            match part {
                Pin(id) => {
                    let (_, class, digest) = id.reference_parts();
                    out.push(flag | class);
                    out.extend_from_slice(digest);
                }
                Text(s) if s.len() == 1 => out.extend_from_slice(&[4, s.as_bytes()[0]]),
                Text(s) => {
                    // Search terms, path hashes and stream offsets often use lowercase hex.
                    let packed = hex::decode(s)
                        .ok()
                        .filter(|_| !s.bytes().any(|b| b.is_ascii_uppercase()));
                    let bytes = packed.as_deref().unwrap_or(s.as_bytes());
                    out.push(if packed.is_some() { 3 } else { 2 });
                    out.extend_from_slice(&u16::try_from(bytes.len())?.to_be_bytes());
                    out.extend_from_slice(bytes);
                }
            }
        }
    }
    ensure!(out.len() <= MAX_PAGE, "oversized backing page");
    Ok(out)
}

pub(super) fn decode(stored: &[u8]) -> Result<Page> {
    let (&tag @ (LEAF | BRANCH), mut input) = stored.split_first().context("missing page tag")?
    else {
        bail!("invalid page encoding")
    };
    let mut rows = Vec::with_capacity(FANOUT);
    let mut dictionary: Vec<Part<String>> = Vec::with_capacity(SLOTS);
    let mut remaining = MAX_PAGE;
    let mut key = String::new();
    while let Some(&code) = input.split_off_first() {
        let kind = code & !VALUE;
        let part = match kind {
            0 | 1 => Id::checked_reference(
                1,
                kind.into(),
                input.split_off(..32).context("missing digest")?,
            )
            .map(Pin)?,
            2..=4 => {
                let len = if kind == 4 {
                    1
                } else {
                    let (&len, rest) = input.split_first_chunk().context("missing length")?;
                    input = rest;
                    usize::from(u16::from_be_bytes(len))
                };
                let data = input.split_off(..len).context("truncated key")?;
                Text(if kind == 3 {
                    hex::encode(data)
                } else {
                    std::str::from_utf8(data)?.to_owned()
                })
            }
            slot => dictionary
                .get(usize::from(slot - FIRST_REF))
                .context("missing dictionary entry")?
                .clone(),
        };
        match &part {
            Pin(value) if code >= VALUE => {
                ensure!(
                    rows.len() < FANOUT && key.pop() == Some('/'),
                    "invalid page entry"
                );
                remaining = remaining
                    .checked_sub(key.len() + Id::TEXT_LEN)
                    .context("oversized page")?;
                rows.push((std::mem::take(&mut key), *value));
            }
            Pin(id) => write!(key, "{id}/")?,
            Text(text) => {
                ensure!(
                    code < VALUE && !text.contains('/') && Id::from_text(text.as_bytes()).is_none(),
                    "invalid page component"
                );
                key.push_str(text);
                key.push('/');
            }
        }
        ensure!(key.len() <= remaining, "oversized page");
        if kind < FIRST_REF && dictionary.len() < SLOTS {
            dictionary.push(part);
        }
    }
    ensure!(key.is_empty(), "truncated page entry");
    Ok(if tag == LEAF {
        Page::Leaf(rows)
    } else {
        Page::Branch(rows)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_dictionary_handles_all_tree_keys_and_overflow_literals() -> Result<()> {
        let a = Id::record(b"record");
        let b = Id::blob(b"blob");
        let rows = vec![
            (a.to_string(), a),
            (format!("o/{a}"), b),
            (format!("d/{b}"), b),
            (format!("r/{b}/{a}"), a),
            (format!("f/{a}/{b}"), b),
            (format!("c/{a}/{b}"), b),
            (format!("b/{b}/0000000000000001"), a),
            (format!("n/0012abcd/2!/{b}"), a),
            (format!("w/01234321/{a}"), a),
            (format!("w/AbAb/{a}"), a),
            ("μ//probe/".into(), b),
        ];
        let overflow = (0..FANOUT)
            .map(|i| (format!("a{i}/b{i}/c{i}/d{i}/e{i}/{a}"), b))
            .collect();
        for page in [
            Page::Leaf(rows.clone()),
            Page::Branch(rows),
            Page::Leaf(overflow),
            Page::Leaf(vec![]),
        ] {
            let bytes = encode(&page)?;
            assert_eq!(decode(&bytes)?, page);
            assert!(
                !bytes
                    .windows(Id::TEXT_LEN)
                    .any(|s| Id::from_text(s).is_some())
            );
        }
        let page = Page::Leaf(vec![(a.to_string(), a)]);
        let mut bytes = vec![LEAF];
        bytes.extend_from_slice(a.packed());
        bytes.push(VALUE | FIRST_REF);
        assert_eq!(encode(&page)?, bytes);
        for count in 2..bytes.len() {
            assert!(decode(&bytes[..count]).is_err());
        }
        for invalid in [
            &[][..],
            &[3, 0],
            &[4, 0],
            &[5, 0],
            br#"{"Leaf":[]}"#,
            &[LEAF, FIRST_REF],
            &[BRANCH, 2, 0, 1, b'x', VALUE | FIRST_REF],
            &[LEAF, 2, 0, 1, b'/'],
            &[LEAF, 2, 0, 1, 255],
            &[LEAF, 3, 255, 255],
        ] {
            assert!(decode(invalid).is_err());
        }
        let mut oversized = vec![LEAF];
        oversized.extend_from_slice(a.packed());
        oversized.extend([FIRST_REF; MAX_PAGE / Id::TEXT_LEN]);
        oversized.push(VALUE | FIRST_REF);
        assert!(decode(&oversized).is_err());
        assert!(decode(&encode(&Page::Leaf(vec![(a.to_string(), a); FANOUT + 1]))?).is_err());
        Ok(())
    }
}
