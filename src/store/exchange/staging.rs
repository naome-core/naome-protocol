//! Retained logical bytes for unfinished, verified page imports. SQLite owns the
//! physical page allocation. Shared packets are conservatively charged per transfer.
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

const DEFAULT_LIMIT: i64 = 256 * 1024 * 1024;
// Three serialized identifiers per staged packet or backlink.
pub(super) const ENTRY_BYTES: usize = 208;
const CHECKPOINT_BYTES: usize = 512;

fn installed(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='archive_exchange_staging_limit')",
        [],
        |row| row.get(0),
    )?)
}

// Previous releases stored their witness pages directly in the shared custody tree.
// Their staged objects, backlinks and checkpoints can be counted from existing rows.
fn legacy_usage(db: &Connection, head: Option<&str>) -> Result<i64> {
    Ok(db.query_row(
        "SELECT coalesce(sum(length(s.descriptor)+?2
            + (SELECT coalesce(sum(?3+coalesce(e.length,r.length,length(o.data),0)),0)
               FROM archive_exchange_staged p LEFT JOIN archive_extents e ON e.id=p.id
               LEFT JOIN objects o ON o.id=p.id LEFT JOIN custody_records r ON r.id=p.id
               WHERE p.head=s.head)
            + (SELECT count(*)*?3 FROM archive_exchange_backlinks b WHERE b.head=s.head)),0)
         FROM archive_exchange_sessions s WHERE s.complete=0 AND (?1 IS NULL OR s.head=?1)",
        params![head, CHECKPOINT_BYTES as i64, ENTRY_BYTES as i64],
        |row| row.get(0),
    )?)
}

pub(super) fn prepare(db: &Connection) -> Result<()> {
    if installed(db)? {
        return Ok(());
    }
    db.execute_batch(
        "CREATE TABLE archive_exchange_staging_limit(bytes INTEGER NOT NULL);
         CREATE TABLE archive_exchange_usage(head TEXT PRIMARY KEY,bytes INTEGER NOT NULL) WITHOUT ROWID;
         CREATE TABLE archive_exchange_staged_pages(head TEXT,id TEXT,data BLOB NOT NULL,PRIMARY KEY(head,id)) WITHOUT ROWID;
         CREATE INDEX archive_exchange_staged_object ON archive_exchange_staged(id,head);",
    )?;
    db.execute(
        "INSERT INTO archive_exchange_staging_limit VALUES(?)",
        [DEFAULT_LIMIT],
    )?;
    let mut pending = db.prepare("SELECT head FROM archive_exchange_sessions WHERE complete=0")?;
    let mut rows = pending.query([])?;
    while let Some(row) = rows.next()? {
        let head: String = row.get(0)?;
        db.execute(
            "INSERT INTO archive_exchange_usage VALUES(?,?)",
            params![head, legacy_usage(db, Some(&head))?],
        )?;
    }
    Ok(())
}

pub(super) fn usage(db: &Connection, head: Option<&str>) -> Result<i64> {
    if !installed(db)? {
        return legacy_usage(db, head);
    }
    Ok(match head {
        Some(head) => db
            .query_row(
                "SELECT bytes FROM archive_exchange_usage WHERE head=?",
                [head],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0),
        None => db.query_row(
            "SELECT coalesce(sum(bytes),0) FROM archive_exchange_usage",
            [],
            |row| row.get(0),
        )?,
    })
}

pub(super) fn limit(db: &Connection) -> Result<i64> {
    if !installed(db)? {
        return Ok(DEFAULT_LIMIT);
    }
    Ok(db.query_row(
        "SELECT bytes FROM archive_exchange_staging_limit",
        [],
        |row| row.get(0),
    )?)
}

pub(super) fn account(
    db: &Connection,
    head: &str,
    complete: bool,
    new_bytes: usize,
    descriptor_bytes: usize,
    requested_limit: Option<u64>,
) -> Result<()> {
    if complete {
        db.execute("DELETE FROM archive_exchange_usage WHERE head=?", [head])?;
    } else {
        db.execute(
            "INSERT INTO archive_exchange_usage VALUES(?1,?2+?3)
                    ON CONFLICT(head) DO UPDATE SET bytes=bytes+?2",
            params![
                head,
                i64::try_from(new_bytes)?,
                i64::try_from(descriptor_bytes + CHECKPOINT_BYTES)?
            ],
        )?;
    }
    if let Some(new_limit) = requested_limit {
        db.execute(
            "UPDATE archive_exchange_staging_limit SET bytes=?",
            [i64::try_from(new_limit)?],
        )?;
    }
    if !complete || requested_limit.is_some() {
        ensure!(
            usage(db, None)? <= limit(db)?,
            "archive staging limit exceeded"
        );
    }
    Ok(())
}

pub(super) fn publish_pages(db: &Connection, head: &str) -> Result<()> {
    db.execute(
        "INSERT OR IGNORE INTO custody_pages(id,data)
                SELECT id,data FROM archive_exchange_staged_pages WHERE head=?",
        [head],
    )?;
    db.execute(
        "DELETE FROM archive_exchange_staged_pages WHERE head=?",
        [head],
    )?;
    Ok(())
}

pub(super) fn cancel(db: &Connection, head: &str) -> Result<bool> {
    let complete: Option<bool> = db
        .query_row(
            "SELECT complete FROM archive_exchange_sessions WHERE head=?",
            [head],
            |row| row.get(0),
        )
        .optional()?;
    let Some(complete) = complete else {
        return Ok(false);
    };
    ensure!(!complete, "completed exchange cannot be cancelled");
    prepare(db)?;
    // Select before deleting the staging links. A later independent admission,
    // point disclosure or another pending head may own the same extents.
    db.execute("CREATE TEMP TABLE cancelled_extents AS
                SELECT p.id FROM archive_exchange_staged p WHERE p.head=?1
                AND NOT EXISTS(SELECT 1 FROM objects o WHERE o.id=p.id)
                AND NOT EXISTS(SELECT 1 FROM archive_exchange_staged q WHERE q.id=p.id AND q.head<>?1)",
        [head])?;
    db.execute_batch(
        "DELETE FROM archive_extent_blocks WHERE id IN (SELECT id FROM cancelled_extents);
         DELETE FROM archive_extents WHERE id IN (SELECT id FROM cancelled_extents);
         DROP TABLE temp.cancelled_extents;",
    )?;
    for table in [
        "archive_exchange_staged",
        "archive_exchange_staged_pages",
        "archive_exchange_backlinks",
        "archive_exchange_backlink_state",
        "archive_exchange_usage",
        "archive_exchange_sessions",
    ] {
        db.execute(&format!("DELETE FROM {table} WHERE head=?"), [head])?;
    }
    Ok(true)
}
