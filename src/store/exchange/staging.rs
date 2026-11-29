//! Retained logical bytes for unfinished, verified page imports. SQLite owns the
//! physical page allocation. Shared packets are conservatively charged per transfer.
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

// Three serialized identifiers per staged packet or backlink.
pub(super) const ENTRY_BYTES: usize = 208;
const CHECKPOINT_BYTES: usize = 512;

pub(super) fn usage(db: &Connection, head: Option<&str>) -> Result<i64> {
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
