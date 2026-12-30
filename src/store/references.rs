//! Local navigation only. Never deserialize abbreviations into a wire or evidence ID.
use super::{Archive, ArchiveError, InventoryReader, MAX_SOURCE_BYTES, NotVisible, ReadBudget};
use crate::wire::{Id, IdSet};
use anyhow::{Context, Error, Result, ensure};
use rusqlite::params;
use serde::Serialize;
use std::str::FromStr;

pub const MIN_PREFIX: usize = 4;
pub const NAVIGATION_DIGITS: usize = 12;
pub const MAX_PREFIX_CANDIDATES: usize = 4096;
pub const REFERENCE_BYTES: usize = 64 << 20;

/// A registered snapshot prefix, an explicit working tip (@ or @source), or a full ID.
#[derive(Clone, Debug)]
pub struct HeadRef(Head);

#[derive(Clone, Debug)]
enum Head {
    Pin(Selector),
    Tip(Option<String>),
}

/// A record prefix or a full ID. Full blob IDs remain valid on mixed object paths.
#[derive(Clone, Debug)]
pub struct RecordRef(Selector);

#[derive(Clone, Debug)]
enum Selector {
    Exact(Id),
    Prefix(String),
}

fn parse(text: &str, tag: &str) -> Result<Selector> {
    if let Ok(id) = text.parse::<Id>() {
        ensure!(tag != "1:1:" || !id.is_record(), "expected a snapshot ID");
        return Ok(Selector::Exact(id));
    }
    let digits = text.strip_prefix(tag).unwrap_or(text);
    ensure!(
        (MIN_PREFIX..=64).contains(&digits.len())
            && digits
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "expected a canonical ID or lowercase hexadecimal digest prefix"
    );
    Ok(Selector::Prefix(format!("{tag}{digits}")))
}

impl FromStr for HeadRef {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        if let Some(source) = text.strip_prefix('@') {
            ensure!(
                source.len() <= MAX_SOURCE_BYTES,
                ArchiveError::InvalidSourceName
            );
            Ok(Self(Head::Tip(
                (!source.is_empty()).then(|| source.to_owned()),
            )))
        } else {
            Ok(Self(Head::Pin(parse(text, "1:1:")?)))
        }
    }
}

impl FromStr for RecordRef {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        Ok(Self(parse(text, "1:0:")?))
    }
}

impl From<Id> for HeadRef {
    fn from(id: Id) -> Self {
        Self(Head::Pin(Selector::Exact(id)))
    }
}

impl From<Id> for RecordRef {
    fn from(id: Id) -> Self {
        Self(Selector::Exact(id))
    }
}

impl Default for HeadRef {
    fn default() -> Self {
        Self(Head::Tip(None))
    }
}

// Keep the full pin for unregistered predecessors and collisions.
// A navigation hint must name this exact object in its authorized namespace.
fn navigation(id: Id, unique: impl FnOnce(&str) -> Result<bool>) -> Result<String> {
    let full = id.to_string();
    let prefix = &full[..4 + NAVIGATION_DIGITS];
    if unique(prefix)? {
        Ok(prefix[4..].to_owned())
    } else {
        Ok(full)
    }
}

// Both endpoints are inclusive, including odd nibble counts and an all-f prefix.
fn bounds(prefix: &str) -> Result<[Id; 2]> {
    Ok([
        format!("{prefix:0<68}").parse()?,
        format!("{prefix:f<68}").parse()?,
    ])
}

impl Archive {
    pub(super) fn candidates(&self, sql: &str, values: impl rusqlite::Params) -> Result<Vec<Id>> {
        Ok(self
            .db
            .prepare_cached(sql)?
            .query_map(values, |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    fn matching_heads(&self, prefix: &str) -> Result<Vec<Id>> {
        self.candidates(
            "SELECT id FROM heads WHERE id BETWEEN ?1 AND ?2 ORDER BY id LIMIT 2",
            bounds(prefix)?,
        )
    }

    pub(super) fn head_reference(&self, head: Id) -> Result<String> {
        navigation(head, |prefix| Ok(self.matching_heads(prefix)? == [head]))
    }

    /// Resolve within the same transaction as the subsequent use of the pin.
    pub fn at_head<T>(&self, selector: &HeadRef, run: impl FnOnce(Id) -> Result<T>) -> Result<T> {
        self.with_read_view(|| run(self.resolve_head_ref(selector)?))
    }

    /// Prefixes select registered manifests, never point-only or linked receipt witnesses.
    pub fn resolve_head_ref(&self, selector: &HeadRef) -> Result<Id> {
        self.with_read_view(|| {
            let (matches, missing) = match &selector.0 {
                Head::Pin(Selector::Exact(id)) => return Ok(*id),
                Head::Pin(Selector::Prefix(prefix)) => {
                    (self.matching_heads(prefix)?, ArchiveError::UnknownSnapshot)
                }
                Head::Tip(source) => {
                    // Partial imports are never allowed to displace a local working tip.
                    let sql = format!("{} LIMIT 2", super::snapshot::LIVE_TIPS);
                    let mut tips = self.candidates(&sql, [source])?;
                    if tips.is_empty() {
                        let mut q = self
                            .db
                            .prepare_cached("SELECT id FROM heads WHERE NOT local")?;
                        let mut rows = q.query([])?;
                        let bytes = ReadBudget::new(REFERENCE_BYTES);
                        while tips.len() < 2
                            && let Some(row) = rows.next()?
                        {
                            let candidate = row.get(0)?;
                            if let Some(source) = source {
                                let manifest = self.active_manifest(candidate)?;
                                bytes
                                    .charge(manifest.bytes()?.len())
                                    .map_err(|_| ArchiveError::ReferenceLimit)?;
                                if manifest.source != *source {
                                    continue;
                                }
                            }
                            tips.push(candidate);
                        }
                    }
                    (tips, ArchiveError::NoSnapshot)
                }
            };
            let id = match matches.as_slice() {
                [id] => *id,
                [] => return Err(missing.into()),
                _ => return Err(ArchiveError::AmbiguousHeadReference.into()),
            };
            self.active_manifest(id)?;
            Ok(id)
        })
    }

    /// Resolve a record in the selected inventory under the caller's actual use.
    /// Full IDs are literal pins. The consumer still performs its normal checks.
    pub fn resolve_record_ref(&self, head: Id, record: &RecordRef, purpose: &str) -> Result<Id> {
        match &record.0 {
            Selector::Exact(id) => Ok(*id),
            Selector::Prefix(prefix) => {
                self.with_read_view(|| self.inventory_reader(head)?.record_prefix(prefix, purpose))
            }
        }
    }

    #[cfg(feature = "cli")]
    pub(crate) fn history_record(&self, pin: Option<HeadRef>, record: RecordRef) -> Result<Id> {
        // A literal ID needs no working tip. Always validate an explicit selector.
        if pin.is_none()
            && let Selector::Exact(id) = record.0
        {
            return Ok(id);
        }
        let head = self.active_manifest_id(self.resolve_head_ref(&pin.unwrap_or_default())?)?;
        self.resolve_record_ref(head, &record, "read")
    }

    /// Only commands that already support unsealed local reads use this namespace.
    #[cfg(feature = "cli")]
    pub(crate) fn local_record_ref(&self, record: &RecordRef) -> Result<Id> {
        let prefix = match &record.0 {
            Selector::Exact(id) => return Ok(*id),
            Selector::Prefix(prefix) => prefix,
        };
        self.with_read_view(|| {
            let [first, last] = bounds(prefix)?;
            let candidates = self.candidates(
                "SELECT id FROM objects WHERE id BETWEEN ?1 AND ?2 AND NOT point_only
                 AND data IS NOT NULL ORDER BY id LIMIT ?3",
                params![first, last, MAX_PREFIX_CANDIDATES as i64 + 1],
            )?;
            unique_record(candidates, |id, bytes| {
                let access = self
                    .catalog_access(id)?
                    .context(rusqlite::Error::QueryReturnedNoRows)?;
                bytes.charge(self.size(access)?)?;
                self.check_access(access, "read")?;
                bytes.charge(self.size(id)?)?;
                self.resolve_local(id)?;
                Ok(())
            })
        })
    }
}

impl InventoryReader<'_> {
    /// The caller already verified this record. Most short references have
    /// a single inventory row. Only a collision needs another access check.
    pub(super) fn short_reference(&self, id: Id) -> Result<String> {
        navigation(id, |prefix| {
            let candidates =
                self.tree
                    .borrow_mut()
                    .prefix_after(self.manifest().inventory, prefix, None, 2)?;
            Ok(candidates == [id] || self.record_prefix(prefix, "read").is_ok_and(|r| r == id))
        })
    }

    fn record_prefix(&self, prefix: &str, purpose: &str) -> Result<Id> {
        let candidates = self.tree.borrow_mut().prefix_after(
            self.manifest().inventory,
            prefix,
            None,
            MAX_PREFIX_CANDIDATES + 1,
        )?;
        unique_record(candidates, |id, bytes| {
            ensure!(
                id.to_string().starts_with(prefix),
                ArchiveError::ArchiveReadFailed
            );
            if purpose == "read" {
                self.resolve_bounded(id, bytes)?;
            } else {
                let access = self.read_access(id, false)?;
                bytes.charge(self.archive.size(access)?)?;
                let usage = super::AccessUse::Purpose(purpose);
                self.archive.check_scoped_access(access, usage.purpose())?;
                usage.check_derivative(id, &self.read_payload(id, bytes)?)?;
            }
            Ok(())
        })
    }
}

/// Navigation, search and snapshot differences share the same visibility boundary.
/// A storage failure or exhausted allowance must never be treated as absence.
pub(super) fn visible<T>(read: Result<T>, limit: impl Into<Error>) -> Result<bool> {
    match read {
        Ok(_) => Ok(true),
        Err(e) if e.is::<NotVisible>() => Ok(false),
        Err(e) if e.is::<super::InventoryBudgetExceeded>() => Err(limit.into()),
        Err(_) => Err(ArchiveError::ArchiveReadFailed.into()),
    }
}

fn unique_record(
    candidates: Vec<Id>,
    mut verify: impl FnMut(Id, &mut ReadBudget) -> Result<()>,
) -> Result<Id> {
    ensure!(
        candidates.len() <= MAX_PREFIX_CANDIDATES,
        ArchiveError::ReferenceLimit
    );
    let mut budget = ReadBudget::new(REFERENCE_BYTES);
    let mut found = None;
    for id in candidates {
        if visible(verify(id, &mut budget), ArchiveError::ReferenceLimit)? {
            ensure!(found.is_none(), ArchiveError::AmbiguousRecordReference);
            found = Some(id);
        }
    }
    found.context(ArchiveError::UnavailableInput)
}

/// Declared parentage is not an assertion that the child includes its parents' data.
#[derive(Debug, Serialize)]
pub struct HistoryEntry {
    pub head: Id,
    pub reference: String,
    pub source: String,
    pub parents: IdSet,
    pub local: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readable: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct HistoryPage {
    pub record: Option<Id>,
    pub entries: Vec<HistoryEntry>,
    pub after: Option<Id>,
}

impl Archive {
    /// Browse registered heads in canonical order, including competing children.
    /// Missing and inaccessible records have the same representation.
    pub fn history(
        &self,
        record: Option<Id>,
        after: Option<Id>,
        limit: usize,
    ) -> Result<HistoryPage> {
        ensure!(
            (1..=super::custody::MAX_TIPS).contains(&limit),
            ArchiveError::InvalidTipLimit
        );
        ensure!(
            record.is_none_or(Id::is_record),
            ArchiveError::ExpectedRecord
        );
        self.with_read_view(|| {
            if let Some(cursor) = after {
                ensure!(self.registered_head(cursor)?, ArchiveError::UnknownSnapshot);
            }
            let mut q = self.db.prepare_cached(
                "SELECT id,local FROM heads WHERE id>coalesce(?1,zeroblob(0)) ORDER BY id LIMIT ?2",
            )?;
            let mut rows = q.query(params![after, limit as i64 + 1])?;
            let mut entries = Vec::new();
            let budget = ReadBudget::new(REFERENCE_BYTES);
            while entries.len() < limit
                && let Some(row) = rows.next()?
            {
                let head = row.get(0)?;
                let manifest = self.active_manifest(head)?;
                let readable = if let Some(id) = record {
                    let view = InventoryReader::paged(self, manifest.clone());
                    Some(visible(
                        view.resolve_bounded(id, &mut budget.shared_allowance()),
                        ArchiveError::ReferenceLimit,
                    )?)
                } else {
                    None
                };
                entries.push(HistoryEntry {
                    head,
                    reference: self.head_reference(head)?,
                    source: manifest.source,
                    parents: manifest.parents,
                    local: row.get(1)?,
                    readable,
                });
            }
            Ok(HistoryPage {
                record,
                after: if entries.len() == limit && rows.next()?.is_some() {
                    entries.last().map(|entry| entry.head)
                } else {
                    None
                },
                entries,
            })
        })
    }
}
