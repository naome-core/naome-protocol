use super::{AssessmentReport, MAX_EVALUATION_BYTE_LIMIT, Query, ReadInventory, Receipt};
use crate::{
    profile::{Document, supported_profile},
    store::{Archive, InventoryReader},
    wire::Id,
};
use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeMap;

/// Successful decodes and reused records in notice discovery. These counters do
/// not include inventory witnesses, permission checks or later evidence reads.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct NoticeScanWork {
    pub decoded_records: usize,
    pub decoded_record_bytes: usize,
    pub reused_records: usize,
    pub reused_record_bytes: usize,
}

/// Reuse verified record decoding across assessments in one open archive.
/// Each assessment rechecks the selected snapshot, read access and policy.
pub struct AssessmentSession<'a> {
    archive: &'a Archive,
    cache: CoverageCache,
}

impl<'a> AssessmentSession<'a> {
    pub fn new(archive: &'a Archive) -> Self {
        Self {
            archive,
            cache: CoverageCache::default(),
        }
    }

    /// Issue the same receipt as a one-shot assessment with the same query.
    pub fn assess_and_deposit(
        &mut self,
        head: Id,
        query: &Query,
    ) -> Result<(Id, Receipt, NoticeScanWork)> {
        let report = self.assess_and_deposit_report(head, query)?;
        Ok((report.id, report.receipt, self.cache.work))
    }

    /// Include observed coverage and per-request scan work, even on a warm cache.
    pub fn assess_and_deposit_report(
        &mut self,
        head: Id,
        query: &Query,
    ) -> Result<AssessmentReport> {
        self.archive
            .assess_and_deposit_using(head, query, Some(&mut self.cache))
    }
}

#[derive(Clone, Copy)]
struct Binding {
    profile: Id,
    access: Id,
    bytes: usize,
}

#[derive(Default)]
pub(super) struct CoverageCache {
    records: BTreeMap<Id, (Binding, Document)>,
    bindings: BTreeMap<Id, Binding>,
    profiles: BTreeMap<Id, bool>,
    work: NoticeScanWork,
    revision: Option<(i64, i64, i64)>,
}

impl CoverageCache {
    pub(super) fn begin(&mut self, archive: &Archive) -> Result<()> {
        let (deposits, withdrawn) = archive.archive_revision()?;
        let data = archive
            .db
            .pragma_query_value(None, "data_version", |row| row.get::<_, i64>(0))?;
        // Discard cached bodies on withdrawal or an external change without a
        // catalog append. Even on append, access is proved in the new view.
        if self.revision.is_some_and(|(previous, high_water, epoch)| {
            epoch != withdrawn || (previous != data && deposits <= high_water)
        }) {
            self.records.clear();
        }
        self.revision = Some((data, deposits, withdrawn));
        self.bindings.clear();
        self.profiles.clear();
        self.work = NoticeScanWork::default();
        Ok(())
    }

    pub(super) fn after_write(&mut self, archive: &Archive) -> Result<()> {
        if let Some((_, high_water, _)) = self.revision.as_mut() {
            *high_water = archive.archive_revision()?.0;
        }
        Ok(())
    }

    pub(super) fn read(
        &mut self,
        horizon: &InventoryReader<'_>,
        id: Id,
        bytes: usize,
    ) -> Result<Document> {
        if let Some((binding, document)) = self.records.remove(&id)
            && binding.bytes == bytes
            && horizon
                .readable(id)
                .is_ok_and(|access| access == binding.access)
            && *self.profiles.entry(binding.profile).or_insert_with(|| {
                horizon.resolve(binding.profile).is_ok_and(|(raw, _)| {
                    supported_profile(binding.profile).is_some_and(|profile| raw == profile)
                })
            })
        {
            self.bindings.insert(id, binding);
            self.work.reused_records += 1;
            self.work.reused_record_bytes += bytes;
            return Ok(document);
        }

        let (document, profile, access) = horizon.read_with_binding(id)?;
        self.bindings.insert(
            id,
            Binding {
                profile,
                access,
                bytes,
            },
        );
        self.work.decoded_records += 1;
        self.work.decoded_record_bytes += bytes;
        Ok(document)
    }

    pub(super) fn finish(&mut self, inventory: &mut ReadInventory) -> NoticeScanWork {
        self.records.clear();
        let mut remaining = MAX_EVALUATION_BYTE_LIMIT;
        for (id, binding) in std::mem::take(&mut self.bindings) {
            if binding.bytes <= remaining
                && let Some(document) = inventory.documents.remove(&id)
            {
                remaining -= binding.bytes;
                self.records.insert(id, (binding, document));
            }
        }
        self.work
    }
}
