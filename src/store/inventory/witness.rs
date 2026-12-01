//! Account for each supplied witness inside the import transaction. Temporary indices keep
//! the verifier's memory independent of stream length and disappear on rollback or success.
use super::{Manifest, Page, install_page};
use crate::{store::custody::tree::Tree, wire::Id};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};

pub(in crate::store) struct Witnesses<'a> {
    db: &'a Connection,
    pending: Option<&'a str>,
}

impl<'a> Witnesses<'a> {
    pub fn begin(db: &'a Connection) -> Result<Self> {
        Self::for_import(db, None)
    }
    pub fn for_import(db: &'a Connection, pending: Option<&'a str>) -> Result<Self> {
        db.execute_batch(
            "CREATE TEMP TABLE incoming_pages(id TEXT PRIMARY KEY) WITHOUT ROWID;
            CREATE TEMP TABLE incoming_horizons(id TEXT PRIMARY KEY, header BLOB) WITHOUT ROWID;",
        )?;
        Ok(Self { db, pending })
    }

    pub fn install(&self, id: Id, page: &Page) -> Result<usize> {
        let retained = if let Some(head) = self.pending {
            let data = super::stored_page(id, page)?;
            let rows = self
                .db
                .prepare_cached(
                    "INSERT OR IGNORE INTO archive_exchange_staged_pages(head,id,data)
                 SELECT ?1,?2,?3 WHERE NOT EXISTS(SELECT 1 FROM custody_pages WHERE id=?2)",
                )?
                .execute(params![head, id.to_string(), data])?;
            rows * (data.len() + head.len() + id.to_string().len())
        } else {
            install_page(self.db, id, page)?;
            0
        };
        self.db
            .prepare_cached("INSERT OR IGNORE INTO temp.incoming_pages VALUES(?)")?
            .execute([id.to_string()])?;
        Ok(retained)
    }

    pub fn link(&self, id: Id, bytes: &[u8]) -> Result<()> {
        if Manifest::from_packet(id, bytes).is_some() {
            self.db
                .prepare_cached("INSERT OR IGNORE INTO temp.incoming_horizons VALUES(?,?)")?
                .execute(params![id.to_string(), bytes])?;
        }
        Ok(())
    }

    pub fn used(&self, id: Id) -> Result<()> {
        self.db
            .prepare_cached("DELETE FROM temp.incoming_pages WHERE id=?")?
            .execute([id.to_string()])?;
        Ok(())
    }

    pub fn walk(&self, manifest: &Manifest) -> Result<()> {
        let mut tree = Tree::new(self.db);
        manifest.walk(
            |id| {
                self.used(id)?;
                tree.read_with_staged(id, self.pending)
            },
            |_| Ok(()),
        )
    }

    fn unused(&self) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM temp.incoming_pages)",
            [],
            |r| r.get(0),
        )?)
    }

    pub fn finish(self) -> Result<()> {
        let mut after = String::new();
        while self.unused()? {
            // SQLite aborts an active cursor on rollback. Read one header at a
            // time so the statement is reset before starting the optional walk.
            let next: Option<(String, Vec<u8>)> = self
                .db
                .prepare_cached(
                    "SELECT id, header FROM temp.incoming_horizons WHERE id > ? ORDER BY id LIMIT 1",
                )?
                .query_row([&after], |row| Ok((row.get(0)?, row.get(1)?)))
                .optional()?;
            let Some((id, bytes)) = next else {
                anyhow::bail!("unreferenced inventory witness");
            };
            after = id;
            let linked: Manifest = serde_json::from_slice(&bytes)?;
            // Retain a historical inventory's sidecar pages only after a complete walk.
            self.db.execute_batch("SAVEPOINT linked_witness")?;
            if self.walk(&linked).is_err() {
                self.db.execute_batch("ROLLBACK TO linked_witness")?;
            }
            self.db.execute_batch("RELEASE linked_witness")?;
        }
        self.db
            .execute_batch("DROP TABLE temp.incoming_horizons; DROP TABLE temp.incoming_pages;")?;
        Ok(())
    }
}
