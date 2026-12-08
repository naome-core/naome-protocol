use super::{
    Archive, IndexedRecord, InventoryReader, Passage,
    lexical::{normalize, terms},
    text::{VerifiedTextChunk, index_text_window},
};
use crate::{profile::Document, wire::Id};
use anyhow::{Context, Result, ensure};
use rusqlite::{
    CachedStatement, Connection, OptionalExtension, Transaction, TransactionBehavior, params,
};
use std::collections::BTreeSet;

const BATCH: usize = 16;
const TEXT_BATCH: usize = 4;
// A positive boolean only attested that an extraction bound was reached. Cache
// a distinct value when an omission was observed. Zero still means complete.
const CONFIRMED_GAP: i64 = 2;

// Finishing the record scan and confirming its coverage are distinct. Queue
// uncertain per-record verdicts once, then use the normal bounded refresh.
pub(super) const COVERAGE_CHECKED: i64 = 2;

fn queue_uncertain_gaps(db: &Connection, head: &str) -> Result<()> {
    db.execute(
        "INSERT INTO rep_search_waiting(source,head,object,ready)
         SELECT g.object,g.head,g.object,1 FROM rep_search_gaps g
         JOIN rep_search_entries e ON e.object=g.object AND e.section=0
         WHERE g.head=?1 AND e.coverage NOT IN (0,?2)
           AND EXISTS(SELECT 1 FROM rep_search_visible v WHERE v.head=g.head AND v.entry=e.id)
         ON CONFLICT(source,head,object) DO UPDATE SET ready=1",
        params![head, CONFIRMED_GAP],
    )?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct State {
    cursor: Option<Id>,
    finished: i64,
}

enum Record {
    Cached {
        entries: Vec<i64>,
        limited: bool,
    },
    Extracted {
        record: IndexedRecord,
        discard_cached: bool,
    },
}

impl Archive {
    pub(super) fn init_search(&self) -> Result<()> {
        if crate::store::schema::search_installed(&self.db)? {
            return Ok(());
        }
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        if !crate::store::schema::search_installed(&tx)? {
            tx.execute_batch(crate::store::schema::SEARCH_INDEX)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(super) fn refresh_search(
        &self,
        inventory: &mut InventoryReader<'_>,
        head: &str,
        mut budget: usize,
    ) -> Result<()> {
        self.initialize_visibility(inventory.id()?, head)?;
        let mut state = state(&self.db, head)?.context("search snapshot missing")?;
        while budget > 0 {
            let revision = revision(&self.db)?;
            let count = budget.min(BATCH);
            let ready = ready_objects(&self.db, head, count)?;
            let advancing = ready.is_empty();
            let records = if advancing {
                if state.finished == COVERAGE_CHECKED {
                    break;
                }
                if state.finished == 0 {
                    inventory.records_after(state.cursor, count + 1)?
                } else {
                    Vec::new()
                }
            } else {
                ready
            };
            let finished = records.len() <= count;
            let indexed: Vec<_> = records
                .into_iter()
                .take(count)
                .map(|id| Ok((id, index_record(self, inventory, id)?)))
                .collect::<Result<_>>()?;
            let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
            if self::revision(&tx)? != revision || self::state(&tx, head)? != Some(state) {
                return Ok(());
            }
            for (id, record) in &indexed {
                publish(&tx, head, *id, record)?;
            }
            if advancing {
                state.cursor = indexed.last().map(|(id, _)| *id).or(state.cursor);
                state.finished = if finished {
                    queue_uncertain_gaps(&tx, head)?;
                    COVERAGE_CHECKED
                } else {
                    0
                };
                tx.execute(
                    "UPDATE rep_search_heads SET cursor=?,finished=? WHERE head=?",
                    params![state.cursor.map(|id| id.to_string()), state.finished, head],
                )?;
            }
            tx.commit()?;
            budget -= indexed.len();
        }
        self.refresh_text(inventory, head, budget.min(TEXT_BATCH))
    }

    fn refresh_text(
        &self,
        inventory: &mut InventoryReader<'_>,
        head: &str,
        budget: usize,
    ) -> Result<()> {
        let mut chunk = VerifiedTextChunk::default();
        let mut chunk_revision = None;
        for _ in 0..budget {
            let revision = revision(&self.db)?;
            // A source can be withdrawn between windows or before the publish transaction.
            if chunk_revision != Some(revision) {
                chunk = VerifiedTextChunk::default();
                chunk_revision = Some(revision);
            }
            let Some((entry, object, cursor, length)) = self
                .db
                .query_row(
                    "SELECT t.entry,e.object,t.cursor,t.length FROM rep_search_visible v
                 JOIN rep_search_text t ON t.entry=v.entry
                 JOIN rep_search_entries e ON e.id=t.entry
                 WHERE v.head=? AND t.cursor<t.length ORDER BY e.object LIMIT 1",
                    [head],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                        ))
                    },
                )
                .optional()?
            else {
                break;
            };
            let indexed = index_text_window(
                inventory,
                object.parse()?,
                usize::try_from(cursor)?,
                usize::try_from(length)?,
                &mut chunk,
            );
            let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
            if self::revision(&tx)? != revision {
                break;
            }
            let (passages, next, limited) = indexed?;
            let changed = tx.execute(
                "UPDATE rep_search_text SET cursor=?2 WHERE entry=?1 AND cursor=?3
                   AND EXISTS(SELECT 1 FROM rep_search_visible WHERE head=?4 AND entry=?1)",
                params![entry, i64::try_from(next)?, cursor, head],
            )?;
            if changed != 0 {
                write_passages(&tx, entry, &passages)?;
                if limited {
                    tx.execute(
                        "UPDATE rep_search_entries SET coverage=?2
                         WHERE object=?1 AND section=0 AND coverage IS NOT NULL",
                        params![object, CONFIRMED_GAP],
                    )?;
                    tx.execute(
                        "INSERT OR IGNORE INTO rep_search_gaps(head,object)
                         SELECT head,object FROM rep_search_visible WHERE entry=?",
                        [entry],
                    )?;
                }
            }
            tx.commit()?;
        }
        Ok(())
    }
}

fn revision(db: &Connection) -> Result<i64> {
    Ok(
        db.query_row("SELECT value FROM rep_search_revision", [], |row| {
            row.get(0)
        })?,
    )
}

fn state(db: &Connection, head: &str) -> Result<Option<State>> {
    db.query_row(
        "SELECT cursor,finished FROM rep_search_heads WHERE head=?",
        [head],
        |row| Ok((row.get::<_, Option<String>>(0)?, row.get(1)?)),
    )
    .optional()?
    .map(|(cursor, finished)| {
        Ok(State {
            cursor: cursor.map(|id| id.parse()).transpose()?,
            finished,
        })
    })
    .transpose()
}

pub(super) fn coverage(db: &Connection, head: &str) -> Result<(bool, bool)> {
    Ok(db.query_row(
        "SELECT coalesce((SELECT finished=?2 OR (finished AND NOT EXISTS(
                    SELECT 1 FROM rep_search_gaps WHERE head=?1))
                 FROM rep_search_heads WHERE head=?1), 0)
                AND NOT EXISTS(SELECT 1 FROM rep_search_waiting WHERE head=?1 AND ready)
                AND NOT EXISTS(SELECT 1 FROM rep_search_text t
                    JOIN rep_search_visible v ON v.entry=t.entry WHERE v.head=?1 AND t.cursor<t.length),
                EXISTS(SELECT 1 FROM rep_search_gaps WHERE head=?1)",
        params![head, COVERAGE_CHECKED],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?)
}

fn ready_objects(db: &Connection, head: &str, limit: usize) -> Result<Vec<Id>> {
    db.prepare_cached(
        "SELECT DISTINCT object FROM rep_search_waiting
         WHERE head=? AND ready ORDER BY object LIMIT ?",
    )?
    .query_map(params![head, limit as i64], |row| row.get::<_, String>(0))?
    .map(|row| row?.parse())
    .collect()
}

fn index_record(archive: &Archive, inventory: &mut InventoryReader<'_>, id: Id) -> Result<Record> {
    let db = &archive.db;
    let extract = |view: &mut InventoryReader<'_>, discard_cached| Record::Extracted {
        record: archive.search_sections(view, id),
        discard_cached,
    };
    let key = id.to_string();
    let coverage: Option<i64> = db.query_row(
        "SELECT coverage FROM rep_search_entries WHERE object=? AND section=0 AND coverage IS NOT NULL",
        [&key], |row| row.get(0),
    ).optional()?;
    let limited = match coverage {
        Some(0) => false,
        Some(CONFIRMED_GAP) => true,
        _ => return Ok(extract(inventory, coverage.is_some())),
    };
    let mut statement = db.prepare_cached(
        "SELECT e.id,s.source FROM rep_search_entries e JOIN rep_search_sources s ON s.entry=e.id
         WHERE e.object=? ORDER BY e.id",
    )?;
    let mut rows = statement.query([key])?;
    let mut entries = Vec::new();
    let mut checked = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let id = row.get::<_, String>(1)?.parse()?;
        if checked.insert(id) && inventory.readable(id).is_err() {
            return Ok(extract(inventory, false));
        }
        let entry: i64 = row.get(0)?;
        if entries.last() != Some(&entry) {
            entries.push(entry);
        }
    }
    Ok(Record::Cached { entries, limited })
}

pub(super) struct EntryAccess<'a> {
    db: &'a Connection,
    scoped: bool,
    point_check: Option<CachedStatement<'a>>,
}

impl<'a> EntryAccess<'a> {
    pub(super) fn new(db: &'a Connection, inventory: &InventoryReader<'_>) -> Result<Self> {
        let scoped = inventory.has_exchange_scope()?;
        let point_check = if scoped {
            None
        } else {
            crate::store::point::search_entry_check(db)?
        };
        Ok(Self {
            db,
            scoped,
            point_check,
        })
    }

    pub(super) fn allows(&mut self, inventory: &mut InventoryReader<'_>, entry: i64) -> bool {
        let checked = (|| {
            let requires_check = match &mut self.point_check {
                Some(query) => query.query_row([entry], |row| row.get(0))?,
                None => self.scoped,
            };
            if requires_check {
                entry_readable(self.db, inventory, entry)
            } else {
                Ok(true)
            }
        })();
        checked.unwrap_or(false)
    }
}

fn entry_readable(
    db: &Connection,
    inventory: &mut InventoryReader<'_>,
    entry: i64,
) -> Result<bool> {
    let mut statement = db.prepare_cached("SELECT source FROM rep_search_sources WHERE entry=?")?;
    let mut rows = statement.query([entry])?;
    let mut found = false;
    while let Some(row) = rows.next()? {
        found = true;
        if inventory
            .readable(row.get::<_, String>(0)?.parse()?)
            .is_err()
        {
            return Ok(false);
        }
    }
    Ok(found)
}

fn publish(db: &Connection, head: &str, id: Id, record: &Record) -> Result<()> {
    let key = id.to_string();
    if matches!(
        record,
        Record::Extracted {
            discard_cached: true,
            ..
        }
    ) {
        // Other snapshots must recheck this object's permissions in their own view.
        db.execute(
            "INSERT INTO rep_search_waiting(source,head,object,ready)
             SELECT ?1,v.head,?1,1 FROM rep_search_visible v
             WHERE v.entry=(SELECT id FROM rep_search_entries WHERE object=?1 AND section=0)
             ON CONFLICT(source,head,object) DO UPDATE SET ready=1",
            [&key],
        )?;
        db.execute("DELETE FROM rep_search_entries WHERE object=?", [&key])?;
        db.execute("UPDATE rep_search_revision SET value=value+1", [])?;
    }
    db.execute(
        "INSERT OR IGNORE INTO rep_search_sets(writer) VALUES(?)",
        [head],
    )?;
    db.execute("INSERT OR IGNORE INTO rep_search_head_sets SELECT ?1,id FROM rep_search_sets WHERE writer=?1",[head])?;
    db.execute(
        "DELETE FROM rep_search_set_entries WHERE set_id=(SELECT id FROM rep_search_sets WHERE writer=?1)
         AND entry IN (SELECT id FROM rep_search_entries WHERE object=?2)",
        params![head, key],
    )?;
    db.execute(
        "DELETE FROM rep_search_waiting WHERE head=? AND object=?",
        params![head, key],
    )?;
    let (entries, limited) = match record {
        Record::Cached { entries, limited } => (entries.clone(), *limited),
        Record::Extracted {
            record: extracted, ..
        } => {
            let entries = if let Some(document) = &extracted.document {
                write_sections(db, &key, document, extracted)?
            } else {
                Vec::new()
            };
            for missing in &extracted.missing {
                db.execute(
                    "INSERT OR IGNORE INTO rep_search_waiting(source,head,object) VALUES(?,?,?)",
                    params![missing.to_string(), head, key],
                )?;
            }
            for page in &extracted.missing_pages {
                db.execute(
                    "INSERT OR IGNORE INTO rep_search_waiting(source,head,object,ready)
                     VALUES('page/' || ?1,?2,?3,EXISTS(SELECT 1 FROM custody_pages WHERE id=?1))",
                    params![page.to_string(), head, key],
                )?;
            }
            (entries, extracted.limited)
        }
    };
    for entry in entries {
        db.execute(
            "INSERT OR IGNORE INTO rep_search_set_entries(set_id,entry,object,section)
             SELECT s.id,e.id,e.object,e.section FROM rep_search_sets s,rep_search_entries e WHERE s.writer=?1 AND e.id=?2
             AND NOT EXISTS(SELECT 1 FROM rep_search_visible WHERE head=?1 AND entry=?2)",
            params![head, entry],
        )?;
    }
    if limited {
        db.execute(
            "INSERT OR IGNORE INTO rep_search_gaps VALUES(?,?)",
            params![head, key],
        )?;
    } else {
        db.execute(
            "DELETE FROM rep_search_gaps WHERE head=? AND object=?",
            params![head, key],
        )?;
    }
    Ok(())
}

fn write_sections(
    db: &Connection,
    id: &str,
    document: &Document,
    record: &IndexedRecord,
) -> Result<Vec<i64>> {
    let mut entries = Vec::new();
    let mut lookup =
        db.prepare_cached("SELECT id FROM rep_search_entries WHERE object=? AND section=?")?;
    let mut insert = db.prepare_cached(
        "INSERT INTO rep_search_entries(object,section,kind,subject,scope) VALUES(?,?,?,?,?)",
    )?;
    let mut source = db.prepare_cached("INSERT INTO rep_search_sources VALUES(?,?)")?;
    for (section_number, section) in record.sections.iter().enumerate() {
        let section_number = section_number as i64;
        let existing = lookup
            .query_row(params![id, section_number], |row| row.get(0))
            .optional()?;
        if let Some(key) = existing {
            entries.push(key);
            continue;
        }
        ensure!(!section.sources.is_empty(), "search section has no source");
        let key = insert.insert(params![
            id,
            section_number,
            document.kind as i64,
            document.subject,
            document.scope
        ])?;
        entries.push(key);
        for source_id in &section.sources {
            source.execute(params![source_id.to_string(), key])?;
        }
        if let Some(length) = section.pending_text {
            db.execute(
                "INSERT INTO rep_search_text(entry,length) VALUES(?,?)",
                params![key, i64::try_from(length)?],
            )?;
        }
        write_passages(db, key, &section.passages)?;
    }
    if record.cacheable {
        db.execute(
            "UPDATE rep_search_entries SET coverage=? WHERE object=? AND section=0",
            params![if record.limited { CONFIRMED_GAP } else { 0 }, id],
        )?;
    }
    Ok(entries)
}

fn write_passages(db: &Connection, entry: i64, passages: &[Passage]) -> Result<()> {
    let mut row = db.prepare_cached(
        "INSERT INTO rep_search_passages(entry,location,text,normalized,priority,semantic) VALUES(?,?,?,?,?,?)",
    )?;
    let mut posting = db.prepare_cached("INSERT INTO rep_search_terms VALUES(?,?)")?;
    for passage in passages {
        let normalized = normalize(&passage.text);
        let location = serde_json::to_string(&passage.location)?;
        let id = row.insert(params![
            entry,
            location,
            passage.text,
            normalized,
            passage.priority,
            passage.semantic
        ])?;
        for term in terms(&normalized) {
            posting.execute(params![term, id])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{Kind, PUBLIC};
    use serde_json::json;

    #[test]
    fn lexical_preparation_skips_blob_pages() -> Result<()> {
        let archive = Archive::memory()?;
        let public = Id::blob(PUBLIC);
        let record = Document::new(
            Kind::Question,
            "samples",
            "notebook",
            json!({"statement":"Which leaf belongs in the sample?"}),
            vec![],
        )?;
        let first = archive.document(&record, public)?;
        let other = Document::new(
            Kind::Question,
            "samples",
            "notebook",
            json!({"statement":"Which tree produced the leaf?"}),
            vec![],
        )?;
        let second = archive.document(&other, public)?;
        let [first, last] = [first.min(second), first.max(second)];
        for sample in 0..2048u16 {
            archive.blob(&sample.to_be_bytes(), public)?;
        }
        let head = archive.snapshot_id("notebook", Default::default())?;
        let full_page_count = archive.head(head)?.pages.len() as u64;
        let key = head.to_string();

        for (record, complete) in [(first, false), (last, true)] {
            let mut inventory = archive.inventory_reader(head)?;
            archive.prepare_lexical_index(&mut inventory, &key, 1, false)?;
            let state = state(&archive.db, &key)?.expect("search was prepared");
            assert_eq!(state.cursor, Some(record));
            assert_eq!(coverage(&archive.db, &key)?, (complete, false));
            assert!(
                inventory.tree.borrow().io.backing_reads < full_page_count / 2,
                "a one-record step must not load the blob range"
            );
        }
        Ok(())
    }
}
