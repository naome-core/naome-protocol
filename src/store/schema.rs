use anyhow::{Result, anyhow, ensure};
use rusqlite::Connection;
use std::sync::LazyLock;

pub(super) const APPLICATION_ID: u32 = u32::from_be_bytes(*b"NAOM");
pub(super) const ARCHIVE: &str = include_str!("schema.sql");
pub(super) const SEARCH_INDEX: &str = concat!(
    include_str!("search_index/schema.sql"),
    "\n",
    include_str!("search_index/visibility.sql"),
    "\n",
    include_str!("search_index/positions.sql"),
    "\n",
    include_str!("search_index/vector_visibility.sql"),
);

type Catalog = Vec<String>;

// SQLite stores each explicit table, index, view and trigger definition in its catalog.
// Derive both valid states from the SQL used to create them.
static EXPECTED: LazyLock<Result<(Catalog, Catalog)>> = LazyLock::new(|| {
    let db = Connection::open_in_memory()?;
    db.execute_batch(ARCHIVE)?;
    let archive = catalog(&db)?;
    db.execute_batch(SEARCH_INDEX)?;
    Ok((archive, catalog(&db)?))
});

fn catalog(db: &Connection) -> Result<Catalog> {
    Ok(db
        .prepare(
            "SELECT sql FROM main.sqlite_schema
             WHERE name NOT GLOB 'sqlite_*' ORDER BY type, name",
        )?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

pub(super) fn check(db: &Connection) -> Result<()> {
    let owner: i64 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
    ensure!(
        owner == i64::from(APPLICATION_ID),
        "unsupported archive schema"
    );
    let actual = catalog(db)?;
    let (base, indexed) = EXPECTED
        .as_ref()
        .map_err(|e| anyhow!("cannot load the current archive schema: {e}"))?;
    ensure!(
        &actual == base || &actual == indexed,
        "unsupported archive schema"
    );
    Ok(())
}
