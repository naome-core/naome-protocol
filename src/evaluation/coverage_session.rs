use super::{AssessmentReport, MAX_EVALUATION_BYTE_LIMIT, Query, ReadInventory, Receipt};
use crate::prelude::*;
use crate::{
    profile::{PROFILE, PROFILE_ID},
    store::{Archive, InventoryReader},
};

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
        self.archive.write_batch(|| self.assess_in(head, query))
    }

    pub(crate) fn assess_in(&mut self, head: Id, query: &Query) -> Result<AssessmentReport> {
        self.archive
            .assess_and_deposit_in(head, query, Some(&mut self.cache))
    }
}

struct CachedRecord {
    access: Id,
    bytes: usize,
    // The active assessment owns the decoded record until commit.
    document: Option<Document>,
}

#[derive(Default)]
pub(crate) struct CoverageCache {
    records: BTreeMap<Id, CachedRecord>,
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
        } else {
            // A rolled-back assessment never returned its borrowed records.
            self.records.retain(|_, entry| entry.document.is_some());
        }
        self.revision = Some((data, deposits, withdrawn));
        self.work = NoticeScanWork::default();
        Ok(())
    }

    pub(super) fn after_write(&mut self, archive: &Archive) -> Result<()> {
        if let Some((_, high_water, _)) = self.revision.as_mut() {
            *high_water = archive.archive_revision()?.0;
        }
        Ok(())
    }

    /// Reuse only the immutable decode. The profile check belongs to this
    /// scan and every reader reauthorizes the object at its own horizon.
    pub(super) fn read(
        cache: Option<&mut Self>,
        horizon: &InventoryReader<'_>,
        id: Id,
        bytes: usize,
        checked: &mut bool,
    ) -> Result<Document> {
        let decode = |verified| Archive::read_checked(id, verified, |key| horizon.resolve(key));
        let Some(cache) = cache else {
            return decode(checked).map(|(doc, _)| doc);
        };
        if let Some(entry) = cache.records.get_mut(&id)
            && let Some(document) = entry.document.take()
            && entry.bytes == bytes
            && horizon.readable(id).ok() == Some(entry.access)
            && (*checked
                || horizon
                    .resolve(*PROFILE_ID)
                    .is_ok_and(|(raw, _)| raw == PROFILE))
        {
            *checked = true;
            cache.work.reused_records += 1;
            cache.work.reused_record_bytes += bytes;
            return Ok(document);
        }
        let (document, access) = decode(checked)?;
        cache.records.insert(
            id,
            CachedRecord {
                access,
                bytes,
                document: None,
            },
        );
        cache.work.decoded_records += 1;
        cache.work.decoded_record_bytes += bytes;
        Ok(document)
    }

    pub(super) fn finish(&mut self, inventory: &mut ReadInventory) -> NoticeScanWork {
        let mut remaining = MAX_EVALUATION_BYTE_LIMIT;
        self.records.retain(|id, entry| {
            if entry.document.is_none()
                && entry.bytes <= remaining
                && let Some(document) = inventory.documents.remove(id)
            {
                remaining -= entry.bytes;
                entry.document = Some(document);
                return true;
            }
            false
        });
        self.work
    }
}
