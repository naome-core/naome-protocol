//! Keep every dependency in the closure, including all chunk identities and
//! their permissions. Fetch scientific file content in the budgeted reader.
//! A separate reference to a file or block still requires ordinary resolution.
use super::{Document, Id, Kind};
use crate::{
    profile::DependencyRole,
    store::{
        AccessUse, Archive, Closure, EVIDENCE_DEPTH, InventoryBudgetExceeded, InventoryReader,
        ReadBudget,
    },
    wire::Record,
};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) enum SourceAccess<'a> {
    Budgeted(&'a mut ReadBudget),
    For(AccessUse<'a>),
}

impl InventoryReader<'_> {
    pub(crate) fn walk_sources(
        &self,
        roots: &[Id],
        budget: usize,
        mut access: SourceAccess<'_>,
        can_defer: impl Fn(Id) -> bool,
        mut visit: impl FnMut(Id, &Record, Result<Document>) -> Result<()>,
    ) -> Result<Closure> {
        use SourceAccess::*;
        let fetch = |access: &mut SourceAccess<'_>, id| match access {
            Budgeted(bytes) => self.resolve_bounded(id, bytes),
            For(usage) => self.resolve_with(id, *usage).map(|p| p.0),
        };
        let mut required = BTreeSet::from_iter(roots.iter().copied());
        // Every use must permit deferred block reads. An interpreter needs no byte type.
        let mut readers = BTreeMap::<Id, BTreeSet<Id>>::new();
        let mut byte_types = BTreeSet::new();
        let mut chunks = BTreeMap::new();
        let mut blobs = Vec::new();
        let mut walk = Archive::walk_inputs(roots, budget, EVIDENCE_DEPTH, |id| {
            if !id.is_record() {
                // A later edge can require the same blob as a standalone input.
                blobs.push(id);
                return Ok(vec![]);
            }
            let record = Record::decode(&fetch(&mut access, id)?)?;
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
                            if doc.has_role("interpret") {
                                readers.entry(edge.target).or_default();
                            } else if let Ok(schema) = doc.one("type") {
                                readers.entry(edge.target).or_default().insert(schema);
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
        let mut deferred = BTreeSet::new();
        for (file, blocks) in chunks {
            if !required.contains(&file)
                && readers
                    .get(&file)
                    .is_some_and(|types| types.is_subset(&byte_types))
            {
                deferred.extend(blocks);
            } else {
                required.extend(blocks);
            }
        }
        for id in blobs {
            let result = if deferred.contains(&id) && !required.contains(&id) {
                match &mut access {
                    Budgeted(bytes) => self.readable_bounded(id, bytes),
                    For(usage) => self.authorize(id, *usage).map(drop),
                }
            } else {
                fetch(&mut access, id).map(drop)
            };
            if let Err(error) = result {
                if error.is::<InventoryBudgetExceeded>() {
                    return Err(error);
                }
                walk.visited.remove(&id);
                walk.frontier
                    .insert(id, vec![crate::store::DependencyGap::UnavailableInput]);
            }
        }
        Ok(walk)
    }
}
