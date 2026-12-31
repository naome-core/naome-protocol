//! The storage codec never changes the identity or logical cost of a member.
//! JSON metadata uses a dictionary of complete IDs (FF cannot occur literally).
//! Packed objects declare their original size and have an explicit codec tag.
use super::{ArchiveError::InvalidObject, Id, MAX_BYTES};
use anyhow::{Context, Result, ensure};
use std::{borrow::Cow, io::Write};

const ESCAPE: u8 = 0xff;
const IDS: u8 = 0;
const DEFLATE: u8 = 1;

fn pack(bytes: &[u8]) -> Option<Vec<u8>> {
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

pub(super) fn pack_object(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes == crate::profile::PROFILE || bytes == crate::profile::PUBLIC {
        return None;
    }
    let dictionary = pack(bytes);
    if bytes.len() >= 1024 {
        let mut compressed = miniz_oxide::deflate::compress_to_vec(bytes, 1);
        let best = dictionary.as_ref().map_or(bytes.len(), Vec::len);
        // Avoid paying decode costs for marginal savings on high-entropy inputs.
        if compressed.len() < best - best / 8 {
            compressed.insert(0, DEFLATE);
            return Some(compressed);
        }
    }
    dictionary.and_then(|mut data| {
        data.insert(0, IDS);
        (data.len() < bytes.len()).then_some(data)
    })
}

fn inflate(input: &[u8], size: usize) -> Result<Vec<u8>> {
    use miniz_oxide::inflate::{
        TINFLStatus,
        core::{
            DecompressorOxide, decompress, inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        },
    };
    // Both the global member limit and the caller's logical allowance were
    // checked before this allocation. Require exactly one complete stream.
    let mut output = vec![0; size];
    let mut decoder = Box::<DecompressorOxide>::default();
    let (status, read, written) = decompress(
        &mut decoder,
        input,
        &mut output,
        0,
        TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
    );
    ensure!(
        status == TINFLStatus::Done && read == input.len() && written == size,
        InvalidObject
    );
    Ok(output)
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
        let decoded = match bytes.split_first() {
            Some((&IDS, data)) => expand(data, size)?,
            Some((&DEFLATE, data)) => inflate(data, size)?,
            _ => return Err(InvalidObject.into()),
        };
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
