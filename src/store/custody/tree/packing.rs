//! A page-local dictionary for the ID keys of the inventory and custody trees.
//! Other keys, including stream offsets, use the general byte compression path.
use super::{FANOUT, Id, Page};
use anyhow::{Context, Result, bail, ensure};

const LEAF: u8 = 4;
const BRANCH: u8 = 5;

// 0 and 1 introduce a class and its 32-byte digest. Other bytes refer to
// earlier entries. At most three IDs per row fit in a one-byte dictionary.
const FIRST_REF: u8 = 2;
const _: () = assert!(3 * FANOUT + FIRST_REF as usize <= 256);

pub(super) fn encode(page: &Page) -> Option<Vec<u8>> {
    let (tag, rows) = match page {
        Page::Leaf(rows) => (LEAF, rows),
        Page::Branch(rows) => (BRANCH, rows),
    };
    if rows.len() > FANOUT || rows.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(1 + rows.len() * 40);
    out.push(tag);
    let mut known = Vec::with_capacity(3 * rows.len());
    for (key, value) in rows {
        let (prefix, first, second) = match key.split_once('/') {
            None => (0, key.as_str(), None),
            Some((prefix @ ("o" | "d"), id)) => (prefix.as_bytes()[0], id, None),
            Some((prefix @ ("r" | "f" | "c"), pair)) => {
                let (left, right) = pair.split_once('/')?;
                (prefix.as_bytes()[0], left, Some(right))
            }
            _ => return None,
        };
        out.push(prefix);
        for id in [
            Some(first.parse().ok()?),
            second.map(str::parse).transpose().ok()?,
            Some(*value),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(index) = known.iter().position(|old| *old == id) {
                out.push(FIRST_REF + index as u8);
            } else {
                let (1, class @ (0 | 1), digest) = id.reference_parts() else {
                    return None;
                };
                out.push(class);
                out.extend_from_slice(digest);
                known.push(id);
            }
        }
    }
    Some(out)
}

pub(super) fn decode(stored: &[u8]) -> Result<Option<Page>> {
    let Some((&tag @ (LEAF | BRANCH), mut input)) = stored.split_first() else {
        return Ok(None);
    };
    let mut known = Vec::with_capacity(3 * FANOUT);
    let mut rows = Vec::with_capacity(FANOUT);
    while let Some((&prefix, rest)) = input.split_first() {
        ensure!(rows.len() < FANOUT, "oversized packed inventory page");
        input = rest;
        let mut next = || -> Result<Id> {
            let (&code, tail) = input.split_first().context("missing packed reference")?;
            input = tail;
            if code >= FIRST_REF {
                return known
                    .get(usize::from(code - FIRST_REF))
                    .copied()
                    .context("unknown packed reference");
            }
            let (digest, tail) = input.split_at_checked(32).context("short packed digest")?;
            input = tail;
            let id = Id::checked_reference(1, code.into(), digest)?;
            known.push(id);
            Ok(id)
        };
        let key = match prefix {
            0 => next()?.to_string(),
            b'o' | b'd' => format!("{}/{}", char::from(prefix), next()?),
            b'r' | b'f' | b'c' => format!("{}/{}/{}", char::from(prefix), next()?, next()?),
            _ => bail!("invalid packed inventory key"),
        };
        rows.push((key, next()?));
    }
    ensure!(!rows.is_empty(), "empty packed inventory page");
    Ok(Some(if tag == LEAF {
        Page::Leaf(rows)
    } else {
        Page::Branch(rows)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packing_is_lossless_for_each_key_shape_and_bounded_on_input() -> Result<()> {
        let a = Id::record(b"record");
        let b = Id::blob(b"blob");
        let rows = vec![
            (a.to_string(), a),
            (format!("o/{a}"), b),
            (format!("d/{b}"), b),
            (format!("r/{b}/{a}"), a),
            (format!("f/{a}/{b}"), b),
            (format!("c/{a}/{b}"), b),
        ];
        for page in [Page::Leaf(rows.clone()), Page::Branch(rows)] {
            let packed = encode(&page).unwrap();
            assert_eq!(decode(&packed)?, Some(page));
        }
        for key in ["unrecognized".into(), format!("b/{b}/0000000000000001")] {
            assert!(encode(&Page::Leaf(vec![(key, a)])).is_none());
        }
        for invalid in [
            &[LEAF][..],
            &[LEAF, 0, FIRST_REF],
            &[BRANCH, b'f', 1],
            &[LEAF, b'x'],
        ] {
            assert!(decode(invalid).is_err());
        }
        let mut oversized = encode(&Page::Leaf(vec![(a.to_string(), a)])).unwrap();
        for _ in 0..FANOUT {
            oversized.extend([0, FIRST_REF, FIRST_REF]);
        }
        assert!(decode(&oversized).is_err());
        Ok(())
    }
}
