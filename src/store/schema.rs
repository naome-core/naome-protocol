use anyhow::{Result, anyhow, ensure};
use rusqlite::Connection;
use sqlite3_parser::lexer::{Scanner, sql::Tokenizer};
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
             WHERE name NOT GLOB 'sqlite_*' ORDER BY type, name COLLATE NOCASE",
        )?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

// Compare the original token spans, including quoting, literals and compound operators.
// SQLite ignores comments, spacing and ASCII case in unquoted names and keywords.
fn same_definition(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    let mut left_tokens = Scanner::new(Tokenizer::new());
    let mut right_tokens = Scanner::new(Tokenizer::new());
    loop {
        match (
            left_tokens.scan(left.as_bytes()),
            right_tokens.scan(right.as_bytes()),
        ) {
            (Ok((_, None, _)), Ok((_, None, _))) => return true,
            (Ok((start, Some(_), end)), Ok((other_start, Some(_), other_end))) => {
                let token = &left.as_bytes()[start..end];
                let other = &right.as_bytes()[other_start..other_end];
                if token != other
                    && !(token
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        && token.eq_ignore_ascii_case(other))
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Archive open validates the entire catalog. One table distinguishes the optional index.
pub(super) fn search_installed(db: &Connection) -> Result<bool> {
    Ok(db
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
         WHERE type='table' AND name='rep_search_heads' COLLATE NOCASE)",
        )?
        .query_row([], |row| row.get(0))?)
}

pub(super) fn check(db: &Connection) -> Result<()> {
    let owner: i64 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
    ensure!(
        owner == i64::from(APPLICATION_ID),
        super::ArchiveError::UnsupportedArchiveSchema
    );
    let actual = catalog(db)?;
    let (base, indexed) = EXPECTED
        .as_ref()
        .map_err(|e| anyhow!("cannot load the current archive schema: {e}"))?;
    ensure!(
        [base, indexed]
            .iter()
            .any(|expected| expected.len() == actual.len()
                && expected
                    .iter()
                    .zip(&actual)
                    .all(|(a, b)| same_definition(a, b))),
        super::ArchiveError::UnsupportedArchiveSchema
    );
    Ok(())
}
