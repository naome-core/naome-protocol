//! Keep every dependency in the closure, including all chunk identities and
//! their permissions. Fetch scientific file content in the budgeted reader.
//! A separate reference to a file or block still requires ordinary resolution.
use super::{Document, Id, Kind};
use crate::{
    profile::DependencyRole,
    store::{Archive, DependencyWalk, EVIDENCE_DEPTH, InventoryBudgetExceeded},
    wire::Record,
};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Read {
    Content,
    ChunkAccess,
}

pub(crate) fn walk_sources(
    roots: &[Id],
    budget: usize,
    can_defer: impl Fn(Id) -> bool,
    mut resolve: impl FnMut(Id, Read) -> Result<Vec<u8>>,
    mut visit: impl FnMut(Id, &Record, Result<Document>) -> Result<()>,
) -> Result<DependencyWalk> {
    let mut required = BTreeSet::from_iter(roots.iter().copied());
    let mut files = BTreeSet::new();
    let mut typed = Vec::new();
    let mut byte_types = BTreeSet::new();
    let mut chunks = BTreeMap::new();
    let mut blobs = Vec::new();
    let mut walk = Archive::walk_inputs(roots, budget, EVIDENCE_DEPTH, |id| {
        if !id.is_record() {
            // A later edge can require the same blob as a standalone input.
            blobs.push(id);
            return Ok(vec![]);
        }
        let record = Record::decode(&resolve(id, Read::Content)?)?;
        let decoded = Document::decode(&record);
        required.extend([record.profile, record.access]);
        match &decoded {
            Ok(doc) if doc.is_chunk_descriptor() => {
                chunks.insert(
                    id,
                    doc.inputs
                        .iter()
                        .map(|edge| edge.target)
                        .collect::<Vec<_>>(),
                );
            }
            Ok(doc) => {
                if doc.source_byte_type() {
                    byte_types.insert(id);
                }
                let reader = doc.kind == Kind::Occurrence
                    && can_defer(id)
                    && doc.one("source-input").is_ok();
                for edge in &doc.inputs {
                    if reader && edge.role == "source-input" && edge.target.is_record() {
                        if doc.roles("interpret").next().is_some() {
                            files.insert(edge.target);
                        } else if let Ok(schema) = doc.one("type") {
                            typed.push((edge.target, schema));
                        } else {
                            required.insert(edge.target);
                        }
                    } else if doc.dependency_role(edge) != DependencyRole::ReceiptContext {
                        required.insert(edge.target);
                    }
                }
            }
            Err(_) => required.extend(record.inputs()),
        }
        visit(id, &record, decoded)?;
        Ok(record.inputs().collect())
    })?;
    for (file, schema) in typed {
        if byte_types.contains(&schema) {
            files.insert(file);
        } else {
            required.insert(file);
        }
    }
    let mut deferred = BTreeSet::new();
    for (file, blocks) in chunks {
        if files.contains(&file) && !required.contains(&file) {
            deferred.extend(blocks);
        } else {
            required.extend(blocks);
        }
    }
    for id in blobs {
        let mode = if deferred.contains(&id) && !required.contains(&id) {
            Read::ChunkAccess
        } else {
            Read::Content
        };
        if let Err(error) = resolve(id, mode) {
            if error.is::<InventoryBudgetExceeded>() {
                return Err(error);
            }
            walk.closure.visited.remove(&id);
            walk.closure.frontier.insert(id, error.to_string());
        }
    }
    Ok(walk)
}
