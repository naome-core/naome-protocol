//! Lossless storage of canonical ID text embedded in arbitrary bytes. This
//! codec knows no field names or semantics. In JSON, FF cannot occur literally.
//! Binary objects opt in by recording their original size and escape FF.
use super::{ArchiveError::InvalidObject, Id, MAX_BYTES};
use anyhow::{Context, Result, ensure};
use std::{borrow::Cow, io::Write};

const ESCAPE: u8 = 0xff;

pub(super) fn pack(bytes: &[u8]) -> Option<Vec<u8>> {
    fn copy(out: &mut Vec<u8>, bytes: &[u8]) {
        let mut start = 0;
        for offset in memchr::memchr_iter(ESCAPE, bytes) {
            out.extend_from_slice(&bytes[start..=offset]);
            out.push(ESCAPE);
            start = offset + 1;
        }
        out.extend_from_slice(&bytes[start..]);
    }

    let mut out = Vec::new();
    let mut start = 0;
    for offset in memchr::memmem::find_iter(bytes, b"1:") {
        if offset < start {
            continue;
        }
        let Some(text) = bytes.get(offset..offset + Id::TEXT_LEN) else {
            break;
        };
        if let Some(id) = Id::from_text(text) {
            copy(&mut out, &bytes[start..offset]);
            out.push(ESCAPE);
            out.extend_from_slice(id.packed());
            start = offset + Id::TEXT_LEN;
        }
    }
    if start == 0 {
        return None;
    }
    copy(&mut out, &bytes[start..]);
    (out.len() < bytes.len()).then_some(out)
}

fn expand(mut input: &[u8], limit: usize) -> Result<Vec<u8>> {
    ensure!(input.len() <= limit, InvalidObject);
    let mut out = Vec::with_capacity(input.len());
    while let Some(offset) = memchr::memchr(ESCAPE, input) {
        ensure!(out.len() + offset < limit, InvalidObject);
        out.extend_from_slice(&input[..offset]);
        input = &input[offset + 1..];
        if let Some(rest) = input.strip_prefix(&[ESCAPE]) {
            out.push(ESCAPE);
            input = rest;
        } else {
            ensure!(out.len() + Id::TEXT_LEN <= limit, InvalidObject);
            let id = Id::unpack(input.split_off(..Id::PACKED_LEN).context(InvalidObject)?)?;
            write!(out, "{id}")?;
        }
    }
    ensure!(out.len() + input.len() <= limit, InvalidObject);
    out.extend_from_slice(input);
    Ok(out)
}

pub(super) fn object<'a>(row: &'a rusqlite::Row<'_>) -> Result<Option<Cow<'a, [u8]>>> {
    let Some(bytes) = row.get_ref(0)?.as_blob_or_null()? else {
        return Ok(None);
    };
    Ok(Some(if let Some(size) = row.get::<_, Option<u32>>(1)? {
        let size = size as usize;
        ensure!(bytes.len() < size && size <= MAX_BYTES, InvalidObject);
        let decoded = expand(bytes, size)?;
        ensure!(decoded.len() == size, InvalidObject);
        Cow::Owned(decoded)
    } else {
        ensure!(bytes.len() <= MAX_BYTES, InvalidObject);
        Cow::Borrowed(bytes)
    }))
}

pub(super) fn json(bytes: Vec<u8>) -> Vec<u8> {
    pack(&bytes).unwrap_or(bytes)
}

pub(super) fn read_json(bytes: Vec<u8>, limit: usize) -> Result<Vec<u8>> {
    ensure!(bytes.len() <= limit, InvalidObject);
    if memchr::memchr(ESCAPE, &bytes).is_none() {
        return Ok(bytes);
    }
    expand(&bytes, limit)
}
