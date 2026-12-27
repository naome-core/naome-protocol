//! Admission provenance for payloads received only through a point disclosure.
use super::Archive;
use crate::store::scalar;
use crate::wire::Id;
use anyhow::{Result, ensure};
use rusqlite::Connection;

fn has_points(db: &Connection) -> Result<bool> {
    Ok(scalar(
        db,
        "SELECT EXISTS(SELECT 1 FROM archive_point_only)",
        [],
    )?)
}

pub(super) fn mark_new(db: &Connection, id: Id) -> Result<()> {
    db.prepare_cached(
        "INSERT OR IGNORE INTO archive_point_only(id)
         SELECT ?1 WHERE NOT EXISTS(SELECT 1 FROM objects WHERE id=?1)",
    )?
    .execute([id])?;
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
    }
    Ok(())
}

pub(super) fn promote_staged(db: &Connection, head: &str) -> Result<()> {
    if !has_points(db)? {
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
        Ok(scalar(
            &self.db,
            "SELECT EXISTS(SELECT 1 FROM archive_point_only WHERE id=?)",
            [id],
        )?)
    }

    pub(super) fn require_point_scope(&self, id: Id, access: Id, head: Option<Id>) -> Result<()> {
        if self.point_only(id)? {
            let head = head.ok_or(super::NotVisible(
                "point disclosure requires independent admission for this use",
            ))?;
            ensure!(
                self.point_access(head, id)? == Some(access),
                super::NotVisible("point disclosure is outside this head")
            );
        }
        Ok(())
    }
}
