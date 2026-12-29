//! Local navigation only. Never deserialize abbreviations into a wire or evidence ID.
use super::{Archive, ArchiveError, InventoryReader, MAX_SOURCE_BYTES, NotVisible, ReadBudget};
use crate::wire::Id;
use anyhow::{Context, Result, ensure};
use rusqlite::params;
use serde::Serialize;
use std::str::FromStr;

pub const MIN_PREFIX: usize = 4;
pub const NAVIGATION_DIGITS: usize = 12;
pub const MAX_PREFIX_CANDIDATES: usize = 4096;
pub const REFERENCE_BYTES: usize = 64 << 20;

/// A registered snapshot prefix, an explicit working tip (@ or @source), or a full ID.
#[derive(Clone, Debug)]
pub struct HeadRef(Selector);

/// A record prefix or a full ID. Full blob IDs remain valid on mixed object paths.
#[derive(Clone, Debug)]
pub struct RecordRef(Selector);

#[derive(Clone, Debug)]
enum Selector {
    Exact(Id),
    Prefix(String),
    Tip(Option<String>),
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
    type Err = anyhow::Error;
    fn from_str(text: &str) -> Result<Self> {
        if let Some(source) = text.strip_prefix('@') {
            ensure!(
                source.len() <= MAX_SOURCE_BYTES,
                ArchiveError::InvalidSourceName
            );
            Ok(Self(Selector::Tip(
                (!source.is_empty()).then(|| source.to_owned()),
            )))
        } else {
            Ok(Self(parse(text, "1:1:")?))
        }
    }
}

impl FromStr for RecordRef {
    type Err = anyhow::Error;
    fn from_str(text: &str) -> Result<Self> {
        Ok(Self(parse(text, "1:0:")?))
    }
}

impl From<Id> for HeadRef {
    fn from(id: Id) -> Self {
        Self(Selector::Exact(id))
    }
}

impl From<Id> for RecordRef {
    fn from(id: Id) -> Self {
        Self(Selector::Exact(id))
    }
}

impl Default for HeadRef {
    fn default() -> Self {
        Self(Selector::Tip(None))
    }
}

impl Archive {
    fn candidates(&self, sql: &str, values: impl rusqlite::Params) -> Result<Vec<Id>> {
        Ok(self
            .db
            .prepare_cached(sql)?
            .query_map(values, |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    fn matching_heads(&self, prefix: &str) -> Result<Vec<Id>> {
        self.candidates(
            "SELECT id FROM heads WHERE id>=?1 AND id<?2 ORDER BY id LIMIT 2",
            params![prefix, format!("{prefix}g")],
        )
    }

    /// Keep a full pin for unregistered predecessors and for the rare
    /// collision at the recommended navigation length.
    pub(super) fn head_reference(&self, head: Id) -> Result<String> {
        let full = head.to_string();
        let prefix = &full[..4 + NAVIGATION_DIGITS];
        if self.matching_heads(prefix)? == [head] {
            return Ok(prefix[4..].to_owned());
        }
        Ok(full)
    }

    /// Resolve within the same transaction as the subsequent use of the pin.
    pub fn at_head<T>(&self, selector: &HeadRef, run: impl FnOnce(Id) -> Result<T>) -> Result<T> {
        self.with_read_view(|| run(self.resolve_head_ref(selector)?))
    }

    /// Prefixes select registered manifests, never point-only or linked receipt witnesses.
    pub fn resolve_head_ref(&self, selector: &HeadRef) -> Result<Id> {
        self.with_read_view(|| {
            let (matches,missing) = match &selector.0 {
                Selector::Exact(id) => return Ok(*id),
                Selector::Prefix(prefix) => (self.matching_heads(prefix)?, ArchiveError::UnknownSnapshot),
                Selector::Tip(source) => {
                    // Partial imports are never allowed to displace a local working tip.
                    let mut tips = self.candidates(
                        "SELECT head FROM custody_tips t
                         WHERE (?1 IS NULL OR source=?1) AND NOT EXISTS (
                           SELECT 1 FROM archive_seal_parents p
                           WHERE p.source=t.source AND p.parent=t.head
                         ) LIMIT 2", [source])?;
                    if tips.is_empty() {
                        tips=self.candidates(
                            "SELECT id FROM heads WHERE NOT local AND
                             (?1 IS NULL OR json_extract(CAST(manifest AS TEXT),'$.source')=?1) LIMIT 2", [source])?;
                    }
                    (tips, ArchiveError::NoSnapshot)
                }
            };
            let id = match matches.as_slice() {
                [id]=>*id,
                []=>return Err(missing.into()),
                _=>return Err(ArchiveError::AmbiguousHeadReference.into()),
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
            Selector::Tip(_) => unreachable!(),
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
            Selector::Tip(_) => unreachable!(),
        };
        self.with_read_view(|| {
            let candidates = self.candidates(
                "SELECT id FROM objects WHERE id>=?1 AND id<?2 AND NOT point_only
                 AND data IS NOT NULL ORDER BY id LIMIT ?3",
                params![
                    prefix,
                    format!("{prefix}g"),
                    MAX_PREFIX_CANDIDATES as i64 + 1
                ],
            )?;
            unique_record(candidates, |id, bytes| {
                let access =
                    super::scalar(&self.db, "SELECT access FROM objects WHERE id=?", [id])?;
                bytes.charge(self.size(access)?)?;
                self.check_access(access, |policy| crate::profile::allows(policy, "read"))?;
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
        let full = id.to_string();
        let prefix = &full[..4 + NAVIGATION_DIGITS];
        let candidates =
            self.tree
                .borrow_mut()
                .prefix_after(self.manifest().inventory, prefix, None, 2)?;
        if candidates == [id]
            || self
                .record_prefix(prefix, "read")
                .is_ok_and(|record| record == id)
        {
            return Ok(prefix[4..].to_owned());
        }
        Ok(full)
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
                self.archive
                    .check_scoped_access(access, |policy| usage.permits(policy))?;
                usage.check_derivative(id, &self.read_payload(id, bytes)?)?;
            }
            Ok(())
        })
    }
}

/// Prefix resolution and history must conceal the same inaccessible inputs.
fn visible<T>(read: Result<T>) -> Result<bool> {
    match read {
        Ok(_) => Ok(true),
        Err(e) if e.is::<NotVisible>() => Ok(false),
        Err(e) if e.is::<super::InventoryBudgetExceeded>() => {
            Err(ArchiveError::ReferenceLimit.into())
        }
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
        if visible(verify(id, &mut budget))? {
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
    pub parents: std::collections::BTreeSet<Id>,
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
            let mut q = self
                .db
                .prepare_cached("SELECT id,local FROM heads WHERE id>?1 ORDER BY id LIMIT ?2")?;
            let mut rows = q.query(params![
                after.map(|id| id.to_string()).unwrap_or_default(),
                limit as i64 + 1
            ])?;
            let mut entries = Vec::<HistoryEntry>::new();
            let budget = ReadBudget::new(REFERENCE_BYTES);
            while let Some(row) = rows.next()? {
                if entries.len() == limit {
                    let after = entries.last().map(|e| e.head);
                    return Ok(HistoryPage {
                        record,
                        entries,
                        after,
                    });
                }
                let head = row.get(0)?;
                let manifest = self.active_manifest(head)?;
                let readable = if let Some(id) = record {
                    let view = InventoryReader::paged(self, manifest.clone());
                    let mut reads = budget.shared_allowance();
                    Some(visible(view.resolve_bounded(id, &mut reads))?)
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
                entries,
                after: None,
            })
        })
    }
}
