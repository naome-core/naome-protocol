//! Admission provenance for payloads received only through a point disclosure.
use super::Archive;
use crate::wire::Id;
use anyhow::{Result, ensure};
use rusqlite::{CachedStatement, Connection};

fn table_exists(db: &Connection, name: &str) -> Result<bool> {
    Ok(db
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)")?
        .query_row([name], |row| row.get(0))?)
}

pub(super) fn search_entry_check(db: &Connection) -> Result<Option<CachedStatement<'_>>> {
    let has_points: bool = db
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM archive_point_only)")?
        .query_row([], |row| row.get(0))?;
    if !has_points {
        return Ok(None);
    }
    Ok(Some(db.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM rep_search_sources s WHERE s.entry=?
         AND EXISTS(SELECT 1 FROM archive_point_only p WHERE p.id=s.source))",
    )?))
}

pub(super) fn mark_new(db: &Connection, id: Id) -> Result<()> {
    db.prepare_cached(
        "INSERT OR IGNORE INTO archive_point_only(id)
         SELECT ?1 WHERE NOT EXISTS(SELECT 1 FROM objects WHERE id=?1)",
    )?
    .execute([id.to_string()])?;
    Ok(())
}

pub(super) fn promote(db: &Connection, id: &str) -> Result<()> {
    if db
        .prepare_cached("DELETE FROM archive_point_only WHERE id=?")?
        .execute([id])?
        != 0
    {
        db.prepare_cached(
            "INSERT INTO archive_deposits(serial,id)
             VALUES((SELECT coalesce(max(serial),0)+1 FROM archive_deposits),?)
             ON CONFLICT(id) DO UPDATE SET serial=excluded.serial",
        )?
        .execute([id])?;
        if table_exists(db, "rep_search_revision")? {
            db.execute("UPDATE rep_search_revision SET value=value+1", [])?;
            db.prepare_cached("UPDATE rep_search_waiting SET ready=1 WHERE source=?")?
                .execute([id])?;
        }
    }
    Ok(())
}

pub(super) fn promote_staged(db: &Connection, head: &str) -> Result<()> {
    let has_points: bool = db
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM archive_point_only)")?
        .query_row([], |row| row.get(0))?;
    if !has_points {
        return Ok(());
    }
    let admitted = db.execute(
        "WITH admitted AS MATERIALIZED (
             SELECT q.id, (SELECT coalesce(max(serial),0) FROM archive_deposits)
                          + row_number() OVER (ORDER BY q.id) AS serial
             FROM archive_exchange_staged p JOIN archive_point_only q ON q.id=p.id
             JOIN objects o ON o.id=p.id
             WHERE p.head=?1 AND o.data IS NOT NULL
         )
         INSERT INTO archive_deposits(serial,id)
         SELECT serial,id FROM admitted WHERE true
         ON CONFLICT(id) DO UPDATE SET serial=excluded.serial",
        [head],
    )?;
    if admitted == 0 {
        return Ok(());
    }
    if table_exists(db, "rep_search_revision")? {
        db.execute("UPDATE rep_search_revision SET value=value+1", [])?;
        db.execute(
            "UPDATE rep_search_waiting SET ready=1 WHERE source IN (
                 SELECT q.id FROM archive_exchange_staged p JOIN archive_point_only q ON q.id=p.id
                 JOIN objects o ON o.id=p.id WHERE p.head=? AND o.data IS NOT NULL
             )",
            [head],
        )?;
    }
    db.execute(
        "DELETE FROM archive_point_only WHERE id IN (
             SELECT p.id FROM archive_exchange_staged p JOIN objects o ON o.id=p.id
             WHERE p.head=? AND o.data IS NOT NULL
         )",
        [head],
    )?;
    Ok(())
}

impl Archive {
    pub(super) fn point_only(&self, id: Id) -> Result<bool> {
        Ok(self
            .db
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM archive_point_only WHERE id=?)")?
            .query_row([id.to_string()], |row| row.get(0))?)
    }

    pub(super) fn require_point_scope(&self, id: Id, access: Id, head: Option<Id>) -> Result<()> {
        if self.point_only(id)? {
            let head = head.ok_or_else(|| {
                anyhow::anyhow!("point disclosure requires independent admission for this use")
            })?;
            ensure!(
                self.point_access(head, id)? == Some(access),
                "point disclosure is outside this head"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::StatementStatus;

    #[test]
    fn checking_a_search_entry_does_not_walk_unrelated_points() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "CREATE TABLE archive_point_only(id TEXT PRIMARY KEY) WITHOUT ROWID;
             CREATE TABLE rep_search_sources(source TEXT,entry INTEGER,PRIMARY KEY(source,entry)) WITHOUT ROWID;
             CREATE INDEX rep_search_sources_entry ON rep_search_sources(entry);
             INSERT INTO rep_search_sources VALUES('underlying source',1);
             INSERT INTO archive_point_only VALUES('unrelated point');",
        )?;
        let mut scope = search_entry_check(&db)?.expect("point catalog is nonempty");
        assert!(!scope.query_row([1], |row| row.get::<_, bool>(0))?);
        let baseline = scope.reset_status(StatementStatus::VmStep);
        db.execute_batch(
            "WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<4096)
             INSERT INTO archive_point_only SELECT 'point ' || n FROM ids;",
        )?;
        assert!(!scope.query_row([1], |row| row.get::<_, bool>(0))?);
        assert_eq!(scope.reset_status(StatementStatus::VmStep), baseline);
        db.execute(
            "INSERT INTO archive_point_only VALUES('underlying source')",
            [],
        )?;
        assert!(scope.query_row([1], |row| row.get::<_, bool>(0))?);
        Ok(())
    }
}
